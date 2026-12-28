import { describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DetectionsPage } from '../src/features/detections/DetectionsPage';
import { envelope, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

const finding = {
  finding_id: 'finding_test',
  tenant_id: 'tenant-demo',
  rule_id: 'HW-APT-T1595-001',
  rule_version: 1,
  title: 'Low-and-slow application path discovery',
  description: 'Rejected requests across paths.',
  priority: 'P0',
  tactics: ['reconnaissance'],
  techniques: ['T1595'],
  data_sources: ['highwall.edge'],
  entity_ids: ['asset-web-public'],
  event_ids: ['evt-1'],
  evidence: [
    {
      event_id: 'evt-1',
      observed_at: '2026-12-10T10:00:00.000Z',
      source_id: 'edge-main',
      event_class: 'policy_decision',
    },
  ],
  group_key: ['edge-main', '203.0.113.10'],
  window_start: '2026-12-10T10:00:00.000Z',
  window_end: '2026-12-10T10:05:00.000Z',
  score: 90,
  confidence: 0.75,
  status: 'open',
  created_at: '2026-12-10T10:05:01.000Z',
};

const draft = {
  case_draft_id: 'case_draft_test',
  tenant_id: 'tenant-demo',
  title: 'Multi-stage activity involving asset-web-public',
  summary: 'Correlated findings: HW-APT-T1595-001, HW-APT-T1059-001',
  severity: 'critical',
  finding_ids: ['finding_test', 'finding_second'],
  entity_ids: ['asset-web-public'],
  window_start: '2026-12-10T10:00:00.000Z',
  window_end: '2026-12-10T10:05:00.000Z',
  status: 'draft',
  created_at: '2026-12-10T10:05:01.000Z',
};

describe('DetectionsPage', () => {
  it('renders findings and promotes a case draft', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/findings': { body: envelope([finding], { page: 1, page_size: 1, total: 1 }) },
      'GET /api/v1/case-drafts': { body: envelope([draft], { page: 1, page_size: 1, total: 1 }) },
      'POST /api/v1/case-drafts/case_draft_test/promote': {
        body: envelope({
          case: {
            ...draft,
            case_id: 'case-draft-test',
            status: 'triage',
            summary: draft.summary,
            advisory: 'Review evidence.',
            affected_entity_ids: draft.entity_ids,
            evidence_count: 2,
            updated_at: '2026-12-10T10:05:02.000Z',
            version: 1,
          },
          case_draft_id: draft.case_draft_id,
          created: true,
        }),
      },
    });
    renderWithProviders(<DetectionsPage />, '/detections');

    expect(await screen.findByTestId('finding-table')).toBeInTheDocument();
    expect(screen.getByText('HW-APT-T1595-001')).toBeInTheDocument();
    expect(await screen.findByTestId('case-draft-table')).toBeInTheDocument();
    const drafts = within(screen.getByTestId('case-draft-table'));
    expect(drafts.getByText(draft.title)).toBeInTheDocument();

    await userEvent.click(screen.getByTestId('promote-draft'));
    await userEvent.click(
      within(screen.getByTestId('confirm-dialog')).getByRole('button', { name: 'Promote to case' }),
    );
    expect(await screen.findByTestId('case-promoted')).toHaveTextContent('case-draft-test');
  });

  it('shows the empty detection state', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/findings': { body: envelope([], { page: 1, page_size: 0, total: 0 }) },
      'GET /api/v1/case-drafts': { body: envelope([], { page: 1, page_size: 0, total: 0 }) },
    });
    renderWithProviders(<DetectionsPage />, '/detections');
    expect(await screen.findByTestId('empty-state')).toBeInTheDocument();
  });
});
