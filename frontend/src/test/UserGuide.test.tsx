import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { UserGuidePage } from '../pages/UserGuidePage';
import { DashboardLayout } from '../layouts/DashboardLayout';
import { AuthProvider } from '../context/AuthContext';
import { ThemeProvider } from '../context/ThemeContext';
import { api } from '../services/api';
import { FAQ_ITEMS, GUIDE_SECTIONS, TROUBLESHOOTING_ITEMS } from '../data/userGuideData';

describe('AppShield AI User Guide & Help Center', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    Element.prototype.scrollIntoView = vi.fn();
    Object.assign(navigator, {
      clipboard: {
        writeText: vi.fn().mockResolvedValue(undefined),
      },
    });
    HTMLDialogElement.prototype.showModal = function showModalMock() {
      this.setAttribute('open', 'true');
    };
    HTMLDialogElement.prototype.close = function closeMock() {
      this.removeAttribute('open');
    };
  });

  it('loads landing header, renders all sidebar sections, and switches sections without reload', () => {
    render(
      <MemoryRouter initialEntries={['/user-guide']}>
        <Routes>
          <Route path="/user-guide" element={<UserGuidePage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.getByRole('heading', { name: 'AppShield AI User Guide' })).toBeInTheDocument();
    expect(
      screen.getByText('Everything you need to monitor, understand, and improve your website security.')
    ).toBeInTheDocument();

    const sidebar = screen.getByRole('complementary', { name: 'Documentation Sidebar' });
    for (const sec of GUIDE_SECTIONS) {
      expect(within(sidebar).getByText(sec.title)).toBeInTheDocument();
    }

    fireEvent.click(within(sidebar).getByRole('button', { name: /HTTP \.well-known File Verification/i }));
    expect(screen.getByRole('heading', { name: 'HTTP .well-known File Verification' })).toBeInTheDocument();
    expect(screen.getByText(/Example Verification URL/i)).toBeInTheDocument();

    // Collapsible sidebar toggle works
    fireEvent.click(screen.getByRole('button', { name: 'Collapse guide sidebar' }));
    expect(screen.getByRole('button', { name: 'Expand guide sidebar' })).toBeInTheDocument();
  });

  it('filters real documentation content via search and shows empty state when unmatched', () => {
    render(
      <MemoryRouter initialEntries={['/user-guide']}>
        <UserGuidePage />
      </MemoryRouter>
    );

    const searchInput = screen.getByLabelText('Search documentation');
    fireEvent.change(searchInput, { target: { value: 'Token Mismatch' } });

    const resultsRegion = screen.getByRole('region', { name: 'Documentation search results' });
    expect(within(resultsRegion).getByText(/Troubleshooting: Token Mismatch/i)).toBeInTheDocument();

    fireEvent.click(within(resultsRegion).getByText(/Troubleshooting: Token Mismatch/i));
    expect(screen.getByRole('heading', { name: 'Troubleshooting' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Search documentation'), {
      target: { value: 'nonexistent-xyz-term-999' },
    });
    expect(screen.getByText(/No matching articles, troubleshooting guides, or FAQs were found/i)).toBeInTheDocument();
  });

  it('supports copy buttons, Previous/Next navigation, and mobile drawer', () => {
    render(
      <MemoryRouter initialEntries={['/user-guide?section=http-well-known-verification']}>
        <UserGuidePage />
      </MemoryRouter>
    );

    const copyUrlBtn = screen.getByRole('button', { name: 'Copy Verification URL Example' });
    fireEvent.click(copyUrlBtn);
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
      'https://yourdomain.com/.well-known/appshield-verification.txt'
    );
    expect(screen.getByText('Copied')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Next: Running Security Scans/i }));
    expect(screen.getByRole('heading', { name: 'Running Security Scans' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Prev: HTTP \.well-known File Verification/i }));
    expect(screen.getByRole('heading', { name: 'HTTP .well-known File Verification' })).toBeInTheDocument();

    // Mobile navigation drawer opens and navigates cleanly
    fireEvent.click(screen.getByRole('button', { name: /Topics \(/i }));
    const drawer = screen.getByRole('dialog', { name: 'Documentation navigation drawer' });
    fireEvent.click(within(drawer).getByRole('button', { name: /Demo Mode/i }));
    expect(screen.getByRole('heading', { name: 'Demo Mode' })).toBeInTheDocument();
  });

  it('renders Troubleshooting Center with all 10 errors including HTTP 200 HTML fallback guidance', () => {
    render(
      <MemoryRouter initialEntries={['/user-guide?section=troubleshooting']}>
        <UserGuidePage />
      </MemoryRouter>
    );

    for (const ts of TROUBLESHOOTING_ITEMS) {
      expect(screen.getByRole('button', { name: new RegExp(ts.errorTitle, 'i') })).toBeInTheDocument();
    }

    // Invalid Verification Response should explain React SPA HTML fallback & build file structure
    expect(screen.getAllByText(/Content-Type: text\/html; charset=UTF-8/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/appshield-verification\.txt/i).length).toBeGreaterThan(0);
  });

  it('supports expanding and collapsing FAQs cleanly', () => {
    render(
      <MemoryRouter initialEntries={['/user-guide?section=faq']}>
        <UserGuidePage />
      </MemoryRouter>
    );

    expect(screen.getByText(`Showing ${FAQ_ITEMS.length} documented questions & answers`)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Collapse All' }));
    const firstFaqBtn = screen.getByRole('button', { name: /What is AppShield AI\?/i });
    expect(firstFaqBtn).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(firstFaqBtn);
    expect(firstFaqBtn).toHaveAttribute('aria-expanded', 'true');

    fireEvent.click(screen.getByRole('button', { name: 'Expand All' }));
    const deleteFaqBtn = screen.getByRole('button', { name: /How do I delete a registered website\?/i });
    expect(deleteFaqBtn).toHaveAttribute('aria-expanded', 'true');
  });

  it('includes User Guide navigation item inside DashboardLayout sidebar', () => {
    vi.spyOn(api, 'get').mockResolvedValue({ data: { open_alerts: 0, active_scans: 0 } } as any);

    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={['/user-guide']}>
            <Routes>
              <Route element={<DashboardLayout />}>
                <Route path="/user-guide" element={<UserGuidePage />} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    const guideLink = screen.getByRole('link', { name: 'User Guide' });
    expect(guideLink).toHaveAttribute('href', '/user-guide');
  });
});
