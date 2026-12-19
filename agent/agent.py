"""PC 원격 조작 에이전트. 조작당할 PC에서만 실행하세요.
사용:  python agent.py --site https://내주소.up.railway.app
실행하면 화면에 토큰이 나옵니다. 웹페이지(호스트 화면)에 그 토큰을 붙여넣으면 연결됩니다.
- 127.0.0.1 에서만 접속을 받고, 지정한 사이트(Origin)에서 온 연결만 허용합니다.
- 마우스를 화면 모서리(좌상단)로 확 옮기면 pyautogui 비상정지가 작동합니다.
"""
import argparse, asyncio, json, secrets, logging
import pyautogui
from websockets.asyncio.server import serve

try:
    import pyperclip
except Exception:
    pyperclip = None

pyautogui.PAUSE = 0
pyautogui.FAILSAFE = True
W, H = pyautogui.size()
KEYS = {"Enter": "enter", "Backspace": "backspace", "Escape": "esc", "Tab": "tab",
        "ArrowUp": "up", "ArrowDown": "down", "ArrowLeft": "left", "ArrowRight": "right",
        "Delete": "delete", "Home": "home", "End": "end", "Win": "win"}

def clamp(v):
    return min(max(float(v), 0.0), 1.0)

def handle(m):
    t = m.get("t")
    if t in ("move", "down", "up", "click", "rclick", "dbl") and "x" in m:
        x, y = int(clamp(m["x"]) * (W - 1)), int(clamp(m["y"]) * (H - 1))
        if t == "move": pyautogui.moveTo(x, y)
        elif t == "down": pyautogui.moveTo(x, y); pyautogui.mouseDown()
        elif t == "up": pyautogui.moveTo(x, y); pyautogui.mouseUp()
        elif t == "click": pyautogui.click(x, y)
        elif t == "rclick": pyautogui.click(x, y, button="right")
        elif t == "dbl": pyautogui.doubleClick(x, y)
    elif t == "scroll":
        pyautogui.scroll(int(max(-30, min(30, float(m.get("dy", 0))))) * 20)
    elif t == "key":
        k = KEYS.get(m.get("k"))
        if k: pyautogui.press(k)
    elif t == "text":
        s = str(m.get("s", ""))[:200]
        if s.isascii(): pyautogui.write(s, interval=0)
        elif pyperclip:
            pyperclip.copy(s); pyautogui.hotkey("ctrl", "v")

async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--site", required=True, help="웹사이트 주소 (예: https://xxx.up.railway.app)")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format='[서버로그] %(message)s')
    a.site = a.site.strip().lower()
    token = secrets.token_hex(4).upper()
    origins = [a.site.rstrip("/"), "http://localhost:5000", "http://127.0.0.1:5000"]

    async def handler(ws):
        try:
            first = json.loads(await asyncio.wait_for(ws.recv(), 5))
        except Exception:
            return
        print("[접속 시도]")
        if first.get("t") != "auth" or not secrets.compare_digest(str(first.get("token", "")), token):
            print("[토큰 불일치] 화면에 나온 토큰과 입력한 토큰이 다릅니다"); await ws.close(1008, "bad token"); return
        await ws.send(json.dumps({"ok": True, "w": W, "h": H}))
        print("[연결됨]")
        async for raw in ws:
            try: handle(json.loads(raw))
            except pyautogui.FailSafeException: print("[비상정지]"); return
            except Exception as e: print("err", e)
        print("[연결 끊김]")

    async with serve(handler, "127.0.0.1", a.port, origins=origins):
        print(f"에이전트 실행 중  (화면 {W}x{H})\n토큰: {token}\n웹페이지의 '토큰' 칸에 입력하세요. 종료: Ctrl+C")
        await asyncio.Future()

asyncio.run(main())
