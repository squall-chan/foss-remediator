from flask import Flask, jsonify, session
from jinja2 import Template
from ecdsa import SigningKey, NIST256p

app = Flask(__name__)
app.secret_key = "test-only-placeholder"


@app.route("/api/kyc/check")
def check_kyc():
    session["checked"] = True
    tpl = Template("<div {{ attrs|xmlattr }}>KYC</div>")
    sk = SigningKey.generate(curve=NIST256p)
    sig = sk.sign(b"kyc-ok").hex()
    return jsonify({"html": tpl.render(attrs={"data-ok": "1"}), "sig": sig})
