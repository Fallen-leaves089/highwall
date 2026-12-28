import { describe, expect, it } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { AppShell } from '../src/components/AppShell';
import { CasesPage } from '../src/features/cases/CasesPage';
import { HuntPage } from '../src/features/hunt/HuntPage';
import { envelope, installFetchMock, renderWithProviders, sessionPayload } from './helpers';

const mock = {
  'GET /api/v1/session': { body: envelope(sessionPayload) },
  'GET /api/v1/cases': { body: envelope([], { page: 1, page_size: 25, total: 0 }) },
};

function renderShell(route = '/cases') {
  return renderWithProviders(
    <Routes>
      <Route element={<AppShell />}>
        <Route path="/cases" element={<CasesPage />} />
      </Route>
    </Routes>,
    route,
  );
}

describe('Language switching', () => {
  it('renders the console in English by default', async () => {
    installFetchMock(mock);
    renderShell();

    expect(await screen.findByTestId('demo-badge')).toHaveTextContent('DEMO MODE');
    expect(screen.getByTestId('nav-cases')).toHaveTextContent('Cases');
    expect(screen.getByTestId('nav-hunt')).toHaveTextContent('Hunt');
    expect(screen.getByTestId('nav-approvals')).toHaveTextContent('Approvals');
    expect(screen.getByTestId('nav-system')).toHaveTextContent('System Health');
  });

  it('switches the whole console to Chinese', async () => {
    installFetchMock(mock);
    renderShell();

    await screen.findByTestId('language-switcher');
    await userEvent.selectOptions(screen.getByTestId('language-switcher'), 'zh-CN');

    await waitFor(() => {
      expect(screen.getByTestId('nav-cases')).toHaveTextContent('案件');
    });
    expect(screen.getByTestId('nav-hunt')).toHaveTextContent('狩猎');
    expect(screen.getByTestId('nav-approvals')).toHaveTextContent('审批');
    expect(screen.getByTestId('nav-system')).toHaveTextContent('系统健康');
    expect(screen.getByTestId('demo-badge')).toHaveTextContent('演示模式');
    expect(screen.getByTestId('tenant-scope')).toBeInTheDocument();
  });

  it('translates the case queue and keeps the data untouched', async () => {
    installFetchMock(mock);
    renderShell();

    await screen.findByTestId('language-switcher');
    await userEvent.selectOptions(screen.getByTestId('language-switcher'), 'zh-CN');

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: '案件队列' })).toBeInTheDocument();
    });
    expect(screen.getByText('严重度')).toBeInTheDocument();
    expect(screen.getByText('负责人')).toBeInTheDocument();
    expect(screen.getByText('执行搜索')).toBeInTheDocument();
  });

  it('stores the language preference', async () => {
    installFetchMock(mock);
    renderShell();

    await screen.findByTestId('language-switcher');
    await userEvent.selectOptions(screen.getByTestId('language-switcher'), 'zh-CN');

    await waitFor(() => {
      expect(window.localStorage.getItem('highwall.workbench.language')).toBe('zh-CN');
    });
  });

  it('marks the document language for assistive technology', async () => {
    installFetchMock(mock);
    renderShell();

    await screen.findByTestId('language-switcher');
    await userEvent.selectOptions(screen.getByTestId('language-switcher'), 'zh-CN');

    await waitFor(() => {
      expect(document.documentElement.lang).toBe('zh-CN');
    });
  });

  it('translates the agent conditions of the hunt form', async () => {
    installFetchMock({
      ...mock,
      'GET /api/v1/queries': { body: envelope([], { total: 0 }) },
    });
    renderWithProviders(
      <Routes>
        <Route element={<AppShell />}>
          <Route path="/hunt" element={<HuntPage />} />
        </Route>
      </Routes>,
      '/hunt',
    );

    await screen.findByTestId('language-switcher');
    await userEvent.selectOptions(screen.getByTestId('language-switcher'), 'zh-CN');

    await waitFor(() => {
      expect(screen.getByLabelText('兼容模式')).toBeInTheDocument();
    });
    expect(screen.getByLabelText('Agent ID')).toBeInTheDocument();
    expect(screen.getByLabelText('工具 ID')).toBeInTheDocument();
    expect(screen.getByLabelText('Agent 决策')).toBeInTheDocument();
  });
});
