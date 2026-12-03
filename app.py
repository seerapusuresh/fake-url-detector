from flask import Flask, render_template, request
from detector import analyze_url

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    error = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = analyze_url(url)
        else:
            error = "Please enter a URL to check."

    return render_template("index.html", result=result, error=error)


if __name__ == "__main__":
    app.run(debug=True)
