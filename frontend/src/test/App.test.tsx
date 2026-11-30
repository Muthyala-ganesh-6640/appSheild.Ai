import { describe, it, expect, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ScoreGauge } from '../components/ScoreGauge';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import { LoginPage } from '../pages/LoginPage';
import { RegisterPage } from '../pages/RegisterPage';
import { WebsitesPage } from '../pages/WebsitesPage';
import { AuthProvider } from '../context/AuthContext';
import { ThemeProvider } from '../context/ThemeContext';
import { api } from '../services/api';

describe('AppShield AI UI Components', () => {
  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders ScoreGauge with exact score, grade, and coverage', () => {
    render(<ScoreGauge score={88} grade="Good" coverage={100} />);
    expect(screen.getByText('88')).toBeInTheDocument();
    expect(screen.getByText('Good')).toBeInTheDocument();
    expect(screen.getByText(/100%/)).toBeInTheDocument();
  });

  it('renders accessible StatusBadge and SeverityBadge including Demo and Invalid Verification Response', () => {
    render(
      <div>
        <StatusBadge status="skipped" />
        <StatusBadge status="demo" />
        <StatusBadge status="invalid_verification_response" label="Invalid Verification Response" />
        <SeverityBadge severity="critical" />
      </div>
    );
    expect(screen.getByText('Skipped (N/A)')).toBeInTheDocument();
    expect(screen.getByText('Demo (Simulated)')).toBeInTheDocument();
    expect(screen.getByText('Invalid Verification Response')).toBeInTheDocument();
    expect(screen.getByText('critical')).toBeInTheDocument();
  });

  it('renders LoginPage with Login, Create Account, and Explore Demo buttons', () => {
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <LoginPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );
    expect(screen.getByLabelText(/Email address/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Password/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Login/i })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Create Account/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Explore Demo/i })).toBeInTheDocument();
  });

  it('renders RegisterPage with password rules guidance', () => {
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <RegisterPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );
    expect(screen.getByLabelText(/Full name/i)).toBeInTheDocument();
    expect(screen.getByText(/At least 8 characters/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Create Account/i })).toBeInTheDocument();
  });

  it('removes website and refreshes list after confirmed backend deletion', async () => {
    HTMLDialogElement.prototype.showModal = function showModalMock() {
      this.setAttribute('open', 'true');
    };
    HTMLDialogElement.prototype.close = function closeMock() {
      this.removeAttribute('open');
    };

    const sampleSite = {
      id: '6b0c066becc2b09308f3f6c9',
      domain: 'delete-fixture.example',
      display_url: 'https://delete-fixture.example',
      verification_token: 'appshield-verify-fixture',
      verification_method: 'dns_txt',
      verification_status: 'dns_not_propagated',
      verification_status_label: 'DNS Not Propagated',
      verified_at: null,
      created_at: new Date().toISOString(),
      latest_score: null,
      latest_grade: null,
      latest_scan_status: null,
      last_scan_at: null,
      verification_instructions: null,
    };

    const getSpy = vi
      .spyOn(api, 'get')
      .mockResolvedValueOnce({ data: [sampleSite] } as any)
      .mockResolvedValueOnce({ data: [] } as any);
    const delSpy = vi
      .spyOn(api, 'delete')
      .mockResolvedValueOnce({ status: 200, data: { deleted: true, id: sampleSite.id } } as any);
    vi.spyOn(window, 'confirm').mockReturnValue(true);

    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <WebsitesPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    await waitFor(() => expect(screen.getByText('delete-fixture.example')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /Delete delete-fixture\.example/i }));

    await waitFor(() => expect(screen.getByText('Deleted delete-fixture.example.')).toBeInTheDocument());
    expect(screen.queryByText('delete-fixture.example')).not.toBeInTheDocument();
    expect(delSpy).toHaveBeenCalledWith(`/websites/${sampleSite.id}`);
    expect(getSpy).toHaveBeenCalledTimes(2);
  });

  it('keeps website visible and shows error when backend deletion fails', async () => {
    HTMLDialogElement.prototype.showModal = function showModalMock() {
      this.setAttribute('open', 'true');
    };
    HTMLDialogElement.prototype.close = function closeMock() {
      this.removeAttribute('open');
    };

    const sampleSite = {
      id: '6b0c066becc2b09308f3f6c0',
      domain: 'keep-fixture.example',
      display_url: 'https://keep-fixture.example',
      verification_token: 'appshield-verify-fixture',
      verification_method: 'dns_txt',
      verification_status: 'pending',
      verification_status_label: 'Pending Verification',
      verified_at: null,
      created_at: new Date().toISOString(),
      latest_score: null,
      latest_grade: null,
      latest_scan_status: null,
      last_scan_at: null,
      verification_instructions: null,
    };

    vi.spyOn(api, 'get').mockResolvedValueOnce({ data: [sampleSite] } as any);
    vi.spyOn(api, 'delete').mockRejectedValueOnce(new Error('Database error during delete'));
    vi.spyOn(window, 'confirm').mockReturnValue(true);

    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <WebsitesPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    await waitFor(() => expect(screen.getByText('keep-fixture.example')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /Delete keep-fixture\.example/i }));

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Database error during delete'));
    expect(screen.getByText('keep-fixture.example')).toBeInTheDocument();
  });

  it('displays .well-known instructions, last attempt, and regenerate token control', async () => {
    HTMLDialogElement.prototype.showModal = function showModalMock() {
      this.setAttribute('open', 'true');
    };
    HTMLDialogElement.prototype.close = function closeMock() {
      this.removeAttribute('open');
    };

    const sampleSite = {
      id: '6b0c066becc2b09308f3f6c1',
      domain: 'verify-ui.example',
      display_url: 'https://verify-ui.example',
      verification_token: 'appshield-verify-initial-token',
      verification_method: 'http_well_known',
      verification_status: 'invalid_verification_response',
      verification_status_label: 'Invalid Verification Response',
      last_verification_attempt: '2026-11-29T11:14:08.046Z',
      verification_error: 'Returned HTML instead of text/plain.',
      verified_at: null,
      created_at: new Date().toISOString(),
      latest_score: null,
      latest_grade: null,
      latest_scan_status: null,
      last_scan_at: null,
      verification_instructions: {
        dns_txt_host: '_appshield-verification.verify-ui.example',
        dns_txt_value: 'appshield-verify-initial-token',
        http_well_known_url: 'https://verify-ui.example/.well-known/appshield-verification.txt',
        http_well_known_content: 'appshield-verify-initial-token',
      },
    };

    const regeneratedSite = {
      ...sampleSite,
      verification_token: 'appshield-verify-regenerated-token',
      verification_status: 'pending',
      verification_status_label: 'Pending Verification',
      verification_error: null,
      last_verification_attempt: null,
      verification_instructions: {
        ...sampleSite.verification_instructions,
        dns_txt_value: 'appshield-verify-regenerated-token',
        http_well_known_content: 'appshield-verify-regenerated-token',
      },
    };

    vi.spyOn(api, 'get')
      .mockResolvedValueOnce({ data: [sampleSite] } as any)
      .mockResolvedValueOnce({ data: [regeneratedSite] } as any);
    const postSpy = vi
      .spyOn(api, 'post')
      .mockResolvedValueOnce({ data: regeneratedSite } as any);

    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <WebsitesPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    await waitFor(() => expect(screen.getByText('verify-ui.example')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /Retry Verification/i }));

    await waitFor(() =>
      expect(screen.getByText(/Upload the verification file to your website's/i)).toBeInTheDocument()
    );
    expect(screen.getByText('https://verify-ui.example/.well-known/appshield-verification.txt')).toBeInTheDocument();
    expect(screen.getByText('appshield-verify-initial-token')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Copy verification URL/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Copy verification token/i })).toBeInTheDocument();
    expect(screen.getByText(/Last attempt:/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Regenerate Token/i }));
    await waitFor(() =>
      expect(postSpy).toHaveBeenCalledWith(`/websites/${sampleSite.id}/regenerate-token`)
    );
    await waitFor(() => expect(screen.getByText('appshield-verify-regenerated-token')).toBeInTheDocument());
  });
});
