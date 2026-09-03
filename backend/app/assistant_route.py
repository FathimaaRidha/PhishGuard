from flask import request, jsonify
from .assistant import ask_ollama
import json


def register_assistant_route(api):

    @api.post("/assistant")
    def assistant():

        data = request.get_json(silent=True) or {}

        message = str(data.get("message", "")).strip()

        if not message:
            return jsonify({
                "success": False,
                "error": "Message is required."
            }), 400

        if len(message) > 4000:
            return jsonify({
                "success": False,
                "error": "Message is too long."
            }), 400

        messages = data.get("messages", [])

        if not isinstance(messages, list):
            messages = []

        scan_context = data.get("scan_context")

        if scan_context is not None:

            if isinstance(scan_context, (dict, list)):
                scan_context = json.dumps(
                    scan_context,
                    indent=2,
                    ensure_ascii=False
                )
            else:
                scan_context = str(scan_context)

            scan_context = scan_context[:20000]

        result = ask_ollama(
            message=message,
            messages=messages[-20:],
            scan_context=scan_context
        )

        if not result.get("success"):
            return jsonify({
                "success": False,
                "error": result.get(
                    "error",
                    "AI request failed."
                )
            }), 502

        return jsonify({
            "success": True,
            "answer": result.get("answer", ""),
            "model": result.get("model", "")
        }), 200