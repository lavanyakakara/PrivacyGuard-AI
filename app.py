import os

from flask import Flask, jsonify, make_response, render_template, request

from context_analyzer import analyze_with_context
from privacy_engine import MAX_INPUT_LENGTH

app = Flask(__name__)


def _apply_api_headers(response):
    """Attach zero-cache and local CORS headers to API responses."""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Accept"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


@app.route("/", methods=["GET"])
def index():
    """Render the PrivacyGuard AI homepage."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST", "OPTIONS"])
def analyze_privacy():
    """Inspect submitted text in memory and return real privacy analysis results."""
    if request.method == "OPTIONS":
        return _apply_api_headers(make_response("", 204))

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return _apply_api_headers(
            make_response(
                jsonify(
                    {
                        "status": "error",
                        "message": "Invalid JSON payload. Expected a JSON object with a 'text' field.",
                    }
                ),
                400,
            )
        )

    text = payload.get("text")
    if not isinstance(text, str):
        return _apply_api_headers(
            make_response(
                jsonify(
                    {
                        "status": "error",
                        "message": "The 'text' field must be a string.",
                    }
                ),
                400,
            )
        )

    if not text.strip():
        return _apply_api_headers(
            make_response(
                jsonify(
                    {
                        "status": "error",
                        "message": "Please enter text before requesting a privacy analysis.",
                    }
                ),
                400,
            )
        )

    if len(text) > MAX_INPUT_LENGTH:
        return _apply_api_headers(
            make_response(
                jsonify(
                    {
                        "status": "error",
                        "message": (
                            f"Input exceeds maximum supported length of "
                            f"{MAX_INPUT_LENGTH:,} characters."
                        ),
                    }
                ),
                400,
            )
        )

    try:
        result = analyze_with_context(text)
    except ValueError as exc:
        return _apply_api_headers(
            make_response(jsonify({"status": "error", "message": str(exc)}), 400)
        )
    except Exception:
        return _apply_api_headers(
            make_response(
                jsonify(
                    {
                        "status": "error",
                        "message": "Internal analysis error while processing the request.",
                    }
                ),
                500,
            )
        )

    return _apply_api_headers(make_response(jsonify(result), 200))


@app.route("/health", methods=["GET", "OPTIONS"])
def health():
    """Health check endpoint."""
    if request.method == "OPTIONS":
        return _apply_api_headers(make_response("", 204))
    return _apply_api_headers(make_response(jsonify({"status": "ok"}), 200))


@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(500)
def handle_api_errors(err):
    """Ensure API endpoints always return JSON instead of HTML error pages."""
    status_code = getattr(err, "code", 500)
    if request.path in {"/analyze", "/health"} or request.accept_mimetypes.best == "application/json":
        message = (
            "Method not allowed for this endpoint."
            if status_code == 405
            else "Endpoint not found."
            if status_code == 404
            else "Internal server error."
        )
        return _apply_api_headers(
            make_response(
                jsonify({"status": "error", "message": message}),
                status_code,
            )
        )
    return err


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, host="127.0.0.1", port=port)
