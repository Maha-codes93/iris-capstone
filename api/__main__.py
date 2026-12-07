"""Start the IRIS web app:  python -m api  [--port 8000] [--host 127.0.0.1]"""

import argparse

import uvicorn


def main() -> None:
    ap = argparse.ArgumentParser(description="IRIS web app (FastAPI + React)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    print(f"IRIS is starting: open http://{args.host}:{args.port} in your browser (Ctrl+C to stop)")
    uvicorn.run("api.server:app", host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
