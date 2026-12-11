import axios from 'axios';

export function createRemittanceClient(baseURL = '/api/v1') {
  return axios.create({
    baseURL,
    timeout: 5000,
    headers: { 'Content-Type': 'application/json' }
  });
}

export async function fetchFxQuote(client, { sourceCurrency, targetCurrency, amount }) {
  if (!sourceCurrency || !targetCurrency || !Number.isFinite(Number(amount)) || Number(amount) <= 0) {
    throw new Error('Invalid quote request parameters');
  }
  const response = await client.post('/remittances/quote', {
    sourceCurrency,
    targetCurrency,
    amount: Number(amount)
  });
  return response.data;
}
