const API_URL =
  import.meta.env.VITE_API_URL ||
  (import.meta.env.DEV ? 'http://127.0.0.1:8000' : '')


const request = async (endpoint, options) => {
  const response = await fetch(`${API_URL}${endpoint}`, options)

  if (!response.ok) {
    const error = await response.json()
    throw new Error(error.detail || `API error: ${response.status}`)
  }

  return response.json()
}

const post = (endpoint, body) => request(endpoint, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: body ? JSON.stringify(body) : undefined,
})


/* ================================
   DASHBOARD
================================ */

export const getDashboardStats = () => {
  return request('/stats')
}


/* ================================
   TRAFFIC
================================ */

export const getTraffic = async () => {
  const data = await request('/analytics')
  return data.traffic || []
}


/* ================================
   ANOMALIES
================================ */

export const getAnomalies = () => {
  return request('/anomalies')
}


/* ================================
   NETWORK FLOWS
================================ */

export const getPackets = ({
  limit = 1000,
  offset = 0,
  query = '',
  protocol = '',
  status = '',
} = {}) => {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
    query,
    protocol,
    status,
  })

  return request(`/packets?${params}`)
}


/* ================================
   ANALYTICS
================================ */

export const getAnalytics = () => {
  return request('/analytics')
}


/* ================================
   COMPATIBILITY ALIASES
================================ */

export const getNetworkStats = getDashboardStats

export const getLivePackets = getPackets


/* ================================
   NETWORK TOPOLOGY
================================ */

export const getNetworkTopology = () => {
  return request('/topology')
}

export const getAttackTypes = () => request('/attack-types')

export const getHealth = () => request('/health')

export const getCaptureInterfaces = () => request('/capture/interfaces')

export const getCaptureStatus = () => request('/capture/status')

export const startCapture = (interfaceId) =>
  post('/capture/start', { interface: interfaceId })

export const stopCapture = () => post('/capture/stop')