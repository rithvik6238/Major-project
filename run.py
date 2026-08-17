"""Launch the Talos server.  Usage:  python run.py"""
import uvicorn

from app.config import get_settings

if __name__ == "__main__":
    s = get_settings()
    print(f"\n  Talos AI Security Assistant")
    print(f"  -> http://{s.host}:{s.port}\n")
    uvicorn.run("app.main:app", host=s.host, port=s.port, reload=True)
