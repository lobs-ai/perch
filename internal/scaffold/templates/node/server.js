// {{.Name}} — a perch-native Node app.
//
// perch contract:
//   - bind process.env.PORT on 127.0.0.1 ONLY (perch/Caddy is the sole ingress)
//   - identity arrives in the verified X-Perch-* headers (never trust your own)
//   - expose a /health path for the supervisor
const http = require("http");

const port = process.env.PORT || 3000;

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok");
    return;
  }

  // Verified by perch's authz gate; safe to trust on loopback.
  const email = req.headers["x-perch-email"] || "(anonymous)";
  const via = req.headers["x-perch-via"] || "loopback";

  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(page(email, via));
});

server.listen(port, "127.0.0.1", () => {
  console.log(`{{.Name}} listening on http://127.0.0.1:${port}  →  {{.URL}}`);
});

function page(email, via) {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>{{.Name}} · perch</title>
    <script src="https://cdn.tailwindcss.com"></script>
  </head>
  <body class="min-h-screen bg-slate-950 text-slate-100 antialiased">
    <main class="mx-auto flex min-h-screen max-w-2xl flex-col items-center justify-center gap-6 px-6 text-center">
      <div class="rounded-full border border-slate-700 bg-slate-900 px-4 py-1 text-xs font-medium tracking-wide text-slate-400">
        served by perch · via ${via}
      </div>
      <h1 class="bg-gradient-to-br from-white to-slate-400 bg-clip-text text-5xl font-bold text-transparent">
        {{.Name}}
      </h1>
      <p class="max-w-md text-balance text-slate-400">
        You are signed in as <span class="font-semibold text-white">${email}</span>.
        Edit <code class="rounded bg-slate-800 px-1.5 py-0.5 text-slate-200">server.js</code> and restart.
      </p>
    </main>
  </body>
</html>`;
}
