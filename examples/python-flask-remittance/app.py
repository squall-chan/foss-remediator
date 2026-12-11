from flask import Flask, jsonify, request
from services.receipt_renderer import render_receipt_summary
from services.fx_rate_client import fetch_fx_rate
from services.disclosure_service import render_fx_disclosure
from services.audit_signer import sign_audit_record


def create_app(rate_feed_base_url="http://127.0.0.1:18080"):
    app = Flask(__name__)
    app.config["RATE_FEED_BASE_URL"] = rate_feed_base_url

    @app.get("/health")
    def health():
        return jsonify({"status": "UP", "service": "hk-remittance-flask-api"}), 200

    @app.post("/api/v1/receipts/render")
    def render_receipt():
        data = request.get_json(silent=True) or {}
        ref_id = data.get("refId", "")
        amount = data.get("amount")
        currency = data.get("currency", "HKD")
        if not ref_id or amount is None:
            return jsonify({"error": "refId and amount are required"}), 400
        text = render_receipt_summary(ref_id=ref_id, amount=amount, currency=currency)
        return jsonify({"refId": ref_id, "summary": text}), 200

    @app.get("/api/v1/rates/<currency>")
    def get_rate(currency):
        try:
            payload = fetch_fx_rate(app.config["RATE_FEED_BASE_URL"], currency)
            return jsonify(payload), 200
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 502

    @app.post("/api/v1/disclosures/render")
    def render_disclosure():
        data = request.get_json(silent=True) or {}
        markdown = data.get("markdown", "")
        if not isinstance(markdown, str) or not markdown.strip():
            return jsonify({"error": "markdown payload is required"}), 400
        html = render_fx_disclosure(markdown)
        return jsonify({"html": html}), 200

    @app.post("/api/v1/audit/sign")
    def sign_audit():
        data = request.get_json(silent=True) or {}
        record = data.get("record", "")
        if not isinstance(record, str) or not record.strip():
            return jsonify({"error": "record payload is required"}), 400
        signed = sign_audit_record(record)
        return jsonify(signed), 200

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
