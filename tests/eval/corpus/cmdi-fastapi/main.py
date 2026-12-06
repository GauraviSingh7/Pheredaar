import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.get("/ping")
def ping(host: str):
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return {"output": output.decode()}


@app.get("/archive")
def archive(name: str):
    subprocess.run(f"tar czf /tmp/{name}.tar.gz /var/data", shell=True, check=True)
    return {"archived": name}
