
const API_URL = 'http://127.0.0.1:8000';

// Check whether the backend is running
export async function checkBackend() {
  const response = await fetch(`${API_URL}/health`);

  if (!response.ok) {
    throw new Error('Backend health check failed');
  }

  return response.json();
}

// Send network data to the risk-scoring engine
export async function analyzeRisk(networkData) {
  const response = await fetch(`${API_URL}/risk-score`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(networkData),
  });

  if (!response.ok) {
    throw new Error(`Risk analysis failed: ${response.status}`);
  }

  return response.json();
}

// Send network data for graph analysis
export async function analyzeGraph(networkData) {
  const response = await fetch(`${API_URL}/analyze-graph`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(networkData),
  });

  if (!response.ok) {
    throw new Error(`Graph analysis failed: ${response.status}`);
  }

  return response.json();
}

// Retrieve explainable threat alerts
export async function getAlerts(networkData) {
  const response = await fetch(`${API_URL}/alerts`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(networkData),
  });

  if (!response.ok) {
    throw new Error(`Alert retrieval failed: ${response.status}`);
  }

  return response.json();
}
