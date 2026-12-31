fetch("/api/v2/profile", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-FIC-Token": "FIC_HEADER_VALUE_SECRET_55"
  },
  body: JSON.stringify({ nickname: "ficnick", role: "tester" })
});
axios({ url: "/api/v1/orders/create", method: "post", params: { dryRun: true }, data: { itemId: 42, couponCode: "FIC-COUPON", memo: "demo" } });
$.ajax({ url: "/legacy/admin/export", type: "PUT", data: { format: "csv", scope: "all" } });
const appCfg = { baseURL: "/gateway-api", timeout: 3000 };
