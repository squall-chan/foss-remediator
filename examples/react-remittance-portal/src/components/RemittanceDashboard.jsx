import React, { useState } from 'react';
import { formatRemittanceAmount } from '../utils/currencyFormat.js';
import { createRemittanceClient, fetchFxQuote } from '../services/remittanceApi.js';

export default function RemittanceDashboard({ apiClient = createRemittanceClient() }) {
  const [amount, setAmount] = useState('10000');
  const [quote, setQuote] = useState(null);
  const [error, setError] = useState('');

  async function handleQuote(e) {
    e.preventDefault();
    setError('');
    try {
      const data = await fetchFxQuote(apiClient, {
        sourceCurrency: 'HKD',
        targetCurrency: 'USD',
        amount: Number(amount)
      });
      setQuote(data);
    } catch (err) {
      setError(err.message || 'Quote lookup failed');
    }
  }

  return (
    <section aria-label="Remittance Quote">
      <h2>FX Quote Calculator</h2>
      <form onSubmit={handleQuote}>
        <label>
          Amount (HKD)
          <input
            aria-label="Amount (HKD)"
            value={amount}
            onChange={(e) => setAmount(e.target.value)}
          />
        </label>
        <button type="submit">Get Quote</button>
      </form>
      <p data-testid="formatted-amount">{formatRemittanceAmount(Number(amount) || 0, 'HKD')}</p>
      {quote && (
        <p data-testid="quote-result">
          Converted: {formatRemittanceAmount(quote.convertedAmount, quote.targetCurrency)}
        </p>
      )}
      {error && <p role="alert">{error}</p>}
    </section>
  );
}
