
const form = document.getElementById('scan-form');
const input = document.getElementById('url-input');
const button = document.getElementById('scan-button');
const errorBox = document.getElementById('error-message');
const resultSection = document.getElementById('result-section');

function setLoading(loading) {
  button.disabled = loading;
  button.querySelector('.button-text').textContent =
    loading ? 'Analyzing…' : 'Analyze URL';
}

function renderResult(data) {
  const score = Math.max(
    0,
    Math.min(100, Number(data.risk_score) || 0)
  );

  document.getElementById('risk-score').textContent = score;
  document.getElementById('verdict').textContent = data.verdict;

  document.getElementById('report-domain').textContent =
    data.domain || '';

  document.getElementById('input-url-detail').textContent =
    data.input_url || '';

  document.getElementById('normalized-url').textContent =
    data.normalized_url || '';

  document.getElementById('domain-detail').textContent =
    data.domain || '';

  const list = document.getElementById('findings-list');
  list.replaceChildren();

  (data.findings || []).forEach(item => {
    const row = document.createElement('div');
    row.className = 'finding';

    const message = document.createElement('p');
    message.textContent = item.message;

    row.append(message);
    list.append(row);
  });

  document.getElementById('disclaimer').textContent =
    data.disclaimer || '';

  resultSection.hidden = false;
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  errorBox.hidden = true;

  const url = input.value.trim();

  if (!url) {
    errorBox.textContent = 'Please enter a URL.';
    errorBox.hidden = false;
    return;
  }

  setLoading(true);

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ url })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Analysis failed.');
    }

    renderResult(data);

  } catch (error) {
    errorBox.textContent = error.message;
    errorBox.hidden = false;

  } finally {
    setLoading(false);
  }
});
