var xhr = new XMLHttpRequest();
xhr.open("POST", "/api/xhr/submit");
var httpClient = axios.create({ baseURL: "https://svc06.example.invalid/gw" });
httpClient.post("/v1/orders", { itemId: 1001 });
$.post("/api/jquery/save", { tag: "fic" });
request({ url: "https://svc06.example.invalid/rpc/v2/run", method: "PATCH", headers: { "X-Req-Source": "fic" } });
