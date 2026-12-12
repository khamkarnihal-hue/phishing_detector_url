from flask import Flask, render_template, request, jsonify
from detector import analyze_url

app = Flask(__name__)

@app.get('/')
def home():
    return render_template('index.html')

@app.post('/api/analyze')
def analyze():
    data = request.get_json(silent=True) or request.form
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'Please enter a URL.'}), 400
    try:
        result = analyze_url(url)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

if __name__ == '__main__':
    app.run(debug=True)
