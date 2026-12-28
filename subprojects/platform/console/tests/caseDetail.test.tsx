import { describe, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { CaseDetailPage } from '../src/features/cases/CaseDetailPage';
import {
  agentEventFixture,
  caseFixture,
  entityFixture,
  envelope,
  installFetchMock,
  renderWithProviders,
  sessionPayload,
  timelineFixture,
} from './helpers';

function renderCaseDetail() {
  return renderWithProviders(
    <Routes>
      <Route path="/cases/:caseId" element={<CaseDetailPage />} />
    </Routes>,
    '/cases/case-2026-0001',
  );
}

describe('CaseDetailPage', () => {
  it('renders the summary, the advisory and the timeline', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/case-2026-0001': {
        body: envelope({ ...caseFixture, affected_entities: [entityFixture] }),
      },
      'GET /api/v1/cases/case-2026-0001/timeline': {
        body: envelope(timelineFixture, { page: 1, page_size: 25, total: 1 }),
      },
    });
    renderCaseDetail();

    expect(await screen.findByRole('heading', { name: caseFixture.title })).toBeInTheDocument();
    expect(screen.getByText('Case summary')).toBeInTheDocument();
    expect(screen.getByText('Analyst advisory')).toBeInTheDocument();
    expect(screen.getAllByText(/not an automatic conclusion/i).length).toBeGreaterThan(0);

    const timeline = await screen.findByTestId('timeline');
    expect(within(timeline).getByText(timelineFixture[0].title)).toBeInTheDocument();
    expect(within(timeline).getByText('HW-WAF-001')).toBeInTheDocument();
    expect(within(timeline).getByTestId('decision-blocked')).toBeInTheDocument();
  });

  it('opens the entity drawer from the timeline and closes it with Escape', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/case-2026-0001': {
        body: envelope({ ...caseFixture, affected_entities: [entityFixture] }),
      },
      'GET /api/v1/cases/case-2026-0001/timeline': {
        body: envelope(timelineFixture, { page: 1, page_size: 25, total: 1 }),
      },
      'GET /api/v1/entities/asset-web-public': { body: envelope(entityFixture) },
      'GET /api/v1/entities/asset-web-public/neighbors': { body: envelope([], { total: 0 }) },
      'GET /api/v1/entities/asset-web-public/cases': { body: envelope([], { total: 0 }) },
    });
    renderCaseDetail();

    const entityButton = await screen.findByTestId('timeline-entity');
    await userEvent.click(entityButton);

    const drawer = await screen.findByTestId('entity-drawer');
    expect(within(drawer).getByText('asset-web-public')).toBeInTheDocument();
    expect(within(drawer).getByText('web-public-01')).toBeInTheDocument();

    await userEvent.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByTestId('entity-drawer')).not.toBeInTheDocument();
    });
  });

  it('shows the evidence table with the integrity digest', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/case-2026-0001': { body: envelope(caseFixture) },
      'GET /api/v1/cases/case-2026-0001/timeline': {
        body: envelope(timelineFixture, { page: 1, page_size: 25, total: 1 }),
      },
    });
    renderCaseDetail();

    const evidence = await screen.findByTestId('evidence-table');
    expect(within(evidence).getByText('evt-00010001')).toBeInTheDocument();
    expect(within(evidence).getByText(/sha256:abc/)).toBeInTheDocument();
  });

  it('surfaces the API error when the case does not exist', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/case-2026-0001': {
        status: 404,
        body: {
          error: { code: 'not_found', message: 'The requested case does not exist.', fields: {}, request_id: 'req_test' },
        },
      },
    });
    renderCaseDetail();

    expect(await screen.findByTestId('error-state')).toBeInTheDocument();
    expect(screen.getByText('The requested case does not exist.')).toBeInTheDocument();
  });

  it('shows the compatibility mode and the agent decision when the event carries them', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/case-2026-0001': { body: envelope(caseFixture) },
      'GET /api/v1/cases/case-2026-0001/timeline': {
        body: envelope([agentEventFixture], { page: 1, page_size: 25, total: 1 }),
      },
    });
    renderCaseDetail();

    const timeline = await screen.findByTestId('timeline');
    expect(within(timeline).getByTestId('compatibility-strict')).toHaveTextContent('Strict');
    expect(within(timeline).getByTestId('agent-decision-allow')).toHaveTextContent('Agent allow');

    const evidence = await screen.findByTestId('evidence-table');
    expect(within(evidence).getByTestId('compatibility-strict')).toBeInTheDocument();
    expect(within(evidence).getByTestId('agent-decision-allow')).toBeInTheDocument();
  });

  it('leaves the compatibility and agent columns empty for an event without them', async () => {
    installFetchMock({
      'GET /api/v1/session': { body: envelope(sessionPayload) },
      'GET /api/v1/cases/case-2026-0001': { body: envelope(caseFixture) },
      'GET /api/v1/cases/case-2026-0001/timeline': {
        body: envelope(timelineFixture, { page: 1, page_size: 25, total: 1 }),
      },
    });
    renderCaseDetail();

    const evidence = await screen.findByTestId('evidence-table');
    expect(within(evidence).queryByTestId('compatibility-strict')).not.toBeInTheDocument();
    expect(within(evidence).queryByTestId('agent-decision-allow')).not.toBeInTheDocument();
  });
});
