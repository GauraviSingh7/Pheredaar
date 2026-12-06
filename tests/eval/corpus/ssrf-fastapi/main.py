import requests
from fastapi import FastAPI

app = FastAPI()


@app.get("/fetch")
def fetch(url: str):
    response = requests.get(url, timeout=5)
    return {"status": response.status_code, "body": response.text[:500]}
