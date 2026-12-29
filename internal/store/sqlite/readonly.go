package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
)

// OpenReadOnly 以纯只读方式打开已存在的 SQLite 数据库（历史查询等）：
//   - 路径规范化与 Open 一致，符号链接拒绝；文件不存在返回
//     包装 os.ErrNotExist 的错误，绝不创建新库/目录；
//   - 不迁移、不恢复、不切换 WAL、不获取租约、不修改权限；
//   - application_id/结构/版本校验：非 Cormorant 库或需迁移的旧库
//     明确报错（须先可写打开完成迁移）；
//   - quick_check 全量 + foreign_key_check；
//   - Begin 用普通 BEGIN，连接 mode=ro + query_only，写语句被拒绝。
func OpenReadOnly(path string) (*Store, error) {
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("sqlite: 数据库文件不存在: %w", os.ErrNotExist)
		}
		return nil, fmt.Errorf("sqlite: 访问数据库失败: %w", mapErr(err))
	}
	canonical, err := canonicalDBPath(path, false)
	if err != nil {
		return nil, err
	}
	s := &Store{
		path:     canonical,
		txSem:    make(chan struct{}, 1),
		readOnly: true,
	}
	db, err := sql.Open("sqlite", readOnlyDSN(canonical))
	if err != nil {
		return nil, fmt.Errorf("sqlite: 打开只读数据库失败: %w", mapErr(err))
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)
	s.db = db
	if err := s.initReadOnly(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) initReadOnly(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlite: 获取只读连接失败: %w", mapErr(err))
	}
	defer conn.Close()
	for _, p := range []string{
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
		"PRAGMA query_only=ON",
	} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("sqlite: 设置 %s 失败: %w", p, mapErr(err))
		}
	}
	if err := quickCheckConn(ctx, conn); err != nil {
		return err
	}
	st, err := inspectSchema(ctx, conn)
	if err != nil {
		return err
	}
	if st.version > schemaVersion {
		return fmt.Errorf("sqlite: 数据库 schema 版本 %d 超过本程序支持的 %d", st.version, schemaVersion)
	}
	if err := st.validateAdoption(); err != nil {
		return err
	}
	if st.needsUpgrade() {
		return fmt.Errorf("sqlite: 数据库 schema 版本 %d 低于当前版本 %d 或结构不完整，需先以读写模式打开完成迁移",
			st.version, schemaVersion)
	}
	return foreignKeyCheck(ctx, conn)
}
