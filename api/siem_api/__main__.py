import uvicorn

from siem_api.app import app_from_env

if __name__ == "__main__":
    uvicorn.run(app_from_env(), host="0.0.0.0", port=8000, proxy_headers=False)  # noqa: S104
