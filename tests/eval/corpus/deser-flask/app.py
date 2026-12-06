import base64
import pickle

from flask import Flask, request

app = Flask(__name__)


@app.route("/session", methods=["POST"])
def restore_session():
    blob = base64.b64decode(request.data)
    state = pickle.loads(blob)
    return {"user": state.get("user")}
