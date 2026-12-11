import React from 'react';
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import App from '../App.jsx';

describe('App smoke test', () => {
  it('renders the HK Bank Remittance Portal heading', () => {
    render(<App />);
    expect(screen.getByTestId('hk-remittance-portal')).toBeTruthy();
    expect(screen.getByText(/HK Bank Cross-Border Remittance Portal/i)).toBeTruthy();
  });
});
