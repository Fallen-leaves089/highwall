import { NavLink, Outlet } from 'react-router-dom';
import { Activity, Crosshair, FileCheck2, FolderKanban, Radar, ServerCog } from 'lucide-react';
import { LANGUAGES } from '../i18n/translations';
import { useTranslation } from '../i18n/useTranslation';
import { useSession } from '../state/useSession';

const NAV_ITEMS = [
  { to: '/cases', icon: FolderKanban, labelKey: 'nav.cases' },
  { to: '/hunt', icon: Crosshair, labelKey: 'nav.hunt' },
  { to: '/detections', icon: Radar, labelKey: 'nav.detections' },
  { to: '/approvals', icon: FileCheck2, labelKey: 'nav.approvals' },
  { to: '/system', icon: ServerCog, labelKey: 'nav.system' },
] as const;

export function AppShell() {
  const { role, effectiveRole, setRole, timeZone, setTimeZone, session, sessionError } = useSession();
  const { t, language, setLanguage } = useTranslation();

  // The security mode is only known once the session was loaded. A missing
  // session must never fall back to the demo presentation.
  const isDemo = session?.demo === true;
  const roles = session?.roles ?? (['viewer', 'analyst', 'responder', 'admin'] as const);

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="app-header__identity">
          <Activity size={18} aria-hidden="true" className="app-header__mark" />
          <div className="app-header__titles">
            <p className="app-header__product">HighWall APT Workbench</p>
            <p className="app-header__context">{t('shell.subtitle')}</p>
          </div>
          {isDemo ? (
            <span className="demo-badge" data-testid="demo-badge" title={t('shell.demoBadgeTitle')}>
              {t('shell.demoBadge')}
            </span>
          ) : null}
        </div>
        <div className="app-header__controls">
          <label className="control">
            <span className="control__label">{isDemo ? t('shell.demoRole') : t('shell.role')}</span>
            {session ? (
              isDemo ? (
                <select
                  className="control__input"
                  value={role}
                  onChange={(event) => setRole(event.target.value as typeof role)}
                  aria-label={t('shell.roleSwitcher')}
                  data-testid="role-switcher"
                >
                  {roles.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              ) : (
                <span className="control__static" data-testid="role-static">
                  {effectiveRole}
                </span>
              )
            ) : sessionError ? (
              <span className="control__static control__static--error" data-testid="session-error">
                {t('shell.unavailable')}
              </span>
            ) : (
              <span className="control__static" data-testid="session-loading">
                {t('shell.loading')}
              </span>
            )}
          </label>
          <label className="control">
            <span className="control__label">{t('shell.time')}</span>
            <select
              className="control__input"
              value={timeZone}
              onChange={(event) => setTimeZone(event.target.value as typeof timeZone)}
              aria-label={t('shell.time')}
              data-testid="timezone-switcher"
            >
              <option value="local">{t('shell.localTime')}</option>
              <option value="utc">{t('shell.utc')}</option>
            </select>
          </label>
          {session ? (
            <label className="control">
              <span className="control__label">{t('shell.tenantScope')}</span>
              <span className="control__static" data-testid="tenant-scope">
                {session.tenants.length > 0 ? session.tenants.join(', ') : 'none'}
              </span>
            </label>
          ) : null}
          <label className="control">
            <span className="control__label">{t('common.language')}</span>
            <select
              className="control__input"
              value={language}
              onChange={(event) => setLanguage(event.target.value as typeof language)}
              aria-label={t('common.language')}
              data-testid="language-switcher"
            >
              {LANGUAGES.map((item) => (
                <option key={item.code} value={item.code}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      </header>

      {sessionError ? (
        <p className="session-banner" role="alert" data-testid="session-banner">
          {t('shell.sessionBanner')}
        </p>
      ) : null}

      <nav className="app-nav" aria-label="Primary">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) => `app-nav__link${isActive ? ' app-nav__link--active' : ''}`}
              data-testid={`nav-${item.to.slice(1)}`}
            >
              <Icon size={15} aria-hidden="true" />
              {t(item.labelKey)}
            </NavLink>
          );
        })}
      </nav>

      <main className="app-main" id="main-content">
        <Outlet />
      </main>

      <footer className="app-footer">
        <span>HighWall APT Workbench v0.1</span>
        <span>
          {session
            ? isDemo
              ? t('shell.footerDemo')
              : t('shell.footerLive')
            : t('shell.footerUnknown')}
        </span>
      </footer>
    </div>
  );
}
