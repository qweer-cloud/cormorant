const BASE = "/gateway";
fetch("/api/v2/users?page=1&size=20", {method: "GET", headers: {"X-Trace": "t1"}});
var http = axios.create({baseURL: BASE});
http.get("/v1/orders", {params: {status: "PAID", pageNo: 1}});
