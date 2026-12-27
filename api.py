import asyncio, hmac, os, shutil, tempfile
from aiohttp import web

API_KEY = os.getenv("API_KEY", "").strip()
MAX_BYTES = 2000 * 1024 * 1024
FILES = {"prov": "cert.mobileprovision", "p12": "cert.p12", "ipa": "input.ipa"}


def add_api(server, publish):
    async def sign(request):
        key = request.headers.get("X-API-Key", "")
        if not API_KEY or not hmac.compare_digest(key.encode(), API_KEY.encode()):
            return web.json_response({"error": "API key خەلەتە"}, status=401)
        tmp = tempfile.mkdtemp(prefix="api_")
        try:
            password, got, total = "", {}, 0
            async for part in await request.multipart():
                if part.name == "password":
                    password = await part.text()
                elif part.name in FILES:
                    got[part.name] = os.path.join(tmp, FILES[part.name])
                    with open(got[part.name], "wb") as f:
                        while chunk := await part.read_chunk(1024 * 1024):
                            total += len(chunk)
                            if total > MAX_BYTES:
                                return web.json_response({"error": "فایل ژ 2GB مەزنترە"}, status=413)
                            f.write(chunk)
            if len(got) != 3:
                return web.json_response({"error": "فایلەک کێمە"}, status=400)
            out = os.path.join(tmp, "signed.ipa")
            proc = await asyncio.create_subprocess_exec(
                "zsign", "-k", got["p12"], "-p", password, "-m", got["prov"], "-o", out, got["ipa"],
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            try:
                log, _ = await asyncio.wait_for(proc.communicate(), 1800)
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
            if proc.returncode != 0 or not os.path.exists(out):
                return web.json_response({"error": log.decode(errors="replace")[-500:]}, status=422)
            url, title, version = publish(out)
            return web.json_response({"url": url, "title": str(title), "version": version})
        except Exception as e:
            return web.json_response({"error": str(e)[:300]}, status=500)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    server.router.add_post("/api/sign", sign)
