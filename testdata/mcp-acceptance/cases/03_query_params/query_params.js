fetch("/api/v2/users?page=1&size=20&role=viewer", {method: "GET"});
axios.get("/api/search", {params: {q: "ficdemo", pageNo: 1, sort: "asc"}});
fetch("https://api03.example.invalid/v3/items?category=book&limit=5");
