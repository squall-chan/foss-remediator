import { describe, it, expect } from 'vitest';
import { renderClientBanner, renderPortfolioDisclaimer } from '../WealthDashboard';

describe('WealthDashboard', () => {
  it('renders disclaimer markdown', () => {
    expect(renderPortfolioDisclaimer('**HKMA Notice**')).toContain('HKMA Notice');
  });
  it('renders client banner', () => {
    expect(renderClientBanner('Hello <%= name %>', { name: 'Client' })).toBe('Hello Client');
  });
});
