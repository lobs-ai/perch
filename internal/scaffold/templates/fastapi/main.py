# {{.Name}} — a perch-native FastAPI app.
#
# perch contract:
#   - perch runs: uvicorn main:app --host 127.0.0.1 --port $PORT  (loopback only)
#   - identity arrives in the verified X-Perch-* headers
#   - /health is exposed for the supervisor
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

app = FastAPI()


@app.get("/health", response_class=PlainTextResponse)
def health():
    return "ok"


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    email = request.headers.get("x-perch-email", "(anonymous)")
    via = request.headers.get("x-perch-via", "loopback")
    return PAGE.replace("__EMAIL__", email).replace("__VIA__", via)


PAGE = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>{{.Name}} · perch</title>
    <script src="https://cdn.tailwindcss.com"></script>
  </head>
  <body class="min-h-screen bg-slate-950 text-slate-100 antialiased">
    <main class="mx-auto flex min-h-screen max-w-2xl flex-col items-center justify-center gap-6 px-6 text-center">
      <div class="rounded-full border border-slate-700 bg-slate-900 px-4 py-1 text-xs text-slate-400">served by perch · via __VIA__</div>
      <h1 class="bg-gradient-to-br from-white to-slate-400 bg-clip-text text-5xl font-bold text-transparent">{{.Name}}</h1>
      <p class="max-w-md text-slate-400">Signed in as <span class="font-semibold text-white">__EMAIL__</span>.</p>
    </main>
  </body>
</html>"""
