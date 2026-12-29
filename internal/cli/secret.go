package cli

import (
	"context"
	"fmt"
	"io"

	"cormorant/internal/app"
	"cormorant/internal/secretstore"
)

// runSecret 指纹密钥管理：轮换/状态/pending 收尾/销毁退役钥。
// 密钥丢失或账本不一致一律明确报错，绝不静默生成新钥（C-04）。
func runSecret(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "参数错误: secret 需要子命令: status | rotate | commit-pending | abort-pending | destroy-retired <key-id>")
		return 2
	}
	switch args[0] {
	case "status":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "参数错误: secret status 不接受额外参数: %s\n", safeErrDisplay(args[1]))
			return 2
		}
		oldID, newID, pending, err := secretstore.PendingRotation()
		if err != nil {
			fmt.Fprintf(stderr, "读取密钥状态失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		if pending {
			fmt.Fprintf(stdout, "密钥轮换未完成（pending）：旧钥 %s → 新钥 %s。\n请二选一收尾（不会自动决定）：\n  cormorant secret commit-pending   确认启用新钥（旧钥转退役）\n  cormorant secret abort-pending    放弃轮换，继续使用旧钥\n", oldID, newID)
			return 0
		}
		fp, err := secretstore.LoadFingerprintService()
		if err != nil {
			fmt.Fprintf(stderr, "密钥不可用: %s\n下一步：确认密钥目录未被移动/删除；密钥丢失无法恢复旧指纹去重，请勿删除数据库，先备份后联系维护者。\n", safeErrDisplay(err.Error()))
			return 1
		}
		fmt.Fprintf(stdout, "当前密钥 ID: %s\n退役密钥 ID: %v\n轮换命令: cormorant secret rotate\n", fp.KeyID(), fp.RetiredKeyIDs())
		return 0
	case "rotate":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "参数错误: secret rotate 不接受额外参数: %s\n", safeErrDisplay(args[1]))
			return 2
		}
		p, err := secretstore.RotateKey()
		if err != nil {
			fmt.Fprintf(stderr, "密钥轮换失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		defer p.Close()
		fmt.Fprintf(stdout, "轮换完成。新当前密钥 ID: %s；退役密钥 ID: %v（旧指纹行将在后续扫描去重时自动迁移）。\n", p.KeyID(), p.RetiredKeyIDs())
		return 0
	case "commit-pending":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "参数错误: secret commit-pending 不接受额外参数: %s\n", safeErrDisplay(args[1]))
			return 2
		}
		p, err := secretstore.CommitPendingRotation()
		if err != nil {
			fmt.Fprintf(stderr, "确认轮换失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		defer p.Close()
		fmt.Fprintf(stdout, "已确认启用新钥。当前密钥 ID: %s；退役密钥 ID: %v。\n", p.KeyID(), p.RetiredKeyIDs())
		return 0
	case "abort-pending":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "参数错误: secret abort-pending 不接受额外参数: %s\n", safeErrDisplay(args[1]))
			return 2
		}
		if err := secretstore.AbortPendingRotation(); err != nil {
			fmt.Fprintf(stderr, "放弃轮换失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		fmt.Fprintln(stdout, "已放弃未完成的轮换，继续使用旧钥。")
		return 0
	case "destroy-retired":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "参数错误: 用法: cormorant secret destroy-retired <key-id>")
			return 2
		}
		keyID := args[1]
		rt, err := app.Open(app.Options{})
		if err != nil {
			fmt.Fprintf(stderr, "打开本地数据库失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		stats, serr := rt.FingerprintKeyStats(context.Background())
		cerr := rt.Close()
		if serr != nil {
			fmt.Fprintf(stderr, "查询指纹密钥统计失败: %s\n", safeErrDisplay(serr.Error()))
			return 1
		}
		if cerr != nil {
			fmt.Fprintf(stderr, "警告: 关闭数据库时安全擦除未完成: %s\n", safeErrDisplay(cerr.Error()))
		}
		if n := stats[keyID]; n > 0 {
			fmt.Fprintf(stderr, "拒绝销毁：退役钥 %s 仍有 %d 行指纹未迁移。先正常扫描触发迁移，计数为 0 后再销毁。\n", safeErrDisplay(keyID), n)
			return 1
		}
		if err := secretstore.DestroyRetiredKey(keyID); err != nil {
			fmt.Fprintf(stderr, "销毁退役钥失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		fmt.Fprintf(stdout, "已销毁退役钥 %s。\n", safeErrDisplay(keyID))
		return 0
	default:
		fmt.Fprintf(stderr, "未知子命令: secret %s（可用: status | rotate | commit-pending | abort-pending | destroy-retired <key-id>）\n", safeErrDisplay(args[0]))
		return 2
	}
}
