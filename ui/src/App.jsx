import {Component, useCallback, useEffect, useRef, useState} from 'react';
import {AppShell} from '@astryxdesign/core/AppShell';
import {SideNav, SideNavHeading, SideNavItem, SideNavSection} from '@astryxdesign/core/SideNav';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {Text} from '@astryxdesign/core/Text';
import {VStack} from '@astryxdesign/core/VStack';
import {get, post, url} from './api';
import {Overview, Security, Speed, verdict} from './Checks';
import {CleanUp, FindFiles} from './Files';

const pages = [['overview', 'Overview'], ['security', 'Security'], ['speed', 'Speed'], ['clean', 'Clean up'], ['files', 'Find files']];

const lists = ['security', 'speed', 'limits', 'groups', 'startups'];
const tidy = r => ({...r, ...Object.fromEntries(lists.map(k => [k, r[k] ?? []]))});

// If one page fails, say so there instead of leaving the whole window blank.
class PageGuard extends Component {
  state = {error: null};
  static getDerivedStateFromError(error) { return {error}; }
  render() {
    if (!this.state.error) return this.props.children;
    return <Banner status="error" title="This page couldn't be shown" description={`The other pages still work. Error: ${this.state.error.message}`} />;
  }
}

export function App() {
  const [page, setPage] = useState('overview');
  const [state, setState] = useState({running: true, step: 'Starting', progress: 0, mode: 'quick'});
  const [report, setReport] = useState(null);
  const [gone, setGone] = useState('');
  const seq = useRef(0), timer = useRef(), misses = useRef(0), stopped = useRef(false);

  const tick = useCallback(async () => {
    clearTimeout(timer.current);
    if (stopped.current) return;
    try {
      const s = await get('/state', {seq: seq.current});
      misses.current = 0;
      setState(s);
      if (s.report && s.seq !== seq.current) { seq.current = s.seq; setReport(tidy(s.report)); }
      timer.current = setTimeout(tick, s.running ? 700 : 4000);
    } catch {
      if (++misses.current > 3) return setGone('PC Check has closed. Open the program again to continue.');
      timer.current = setTimeout(tick, 1500);
    }
  }, []);

  useEffect(() => {
    (async () => {
      const s = await get('/state', {seq: 0}).catch(() => null);
      if (s && !s.running && !s.seq) await post('/scan', {mode: 'quick'});
      tick();
    })();
    const bye = () => navigator.sendBeacon(url('/bye'));
    addEventListener('pagehide', bye);
    return () => { removeEventListener('pagehide', bye); clearTimeout(timer.current); };
  }, [tick]);

  const scan = async mode => { await post('/scan', {mode}); tick(); };
  const open = what => what.startsWith('page:') ? setPage(what.slice(5)) : post('/open', {what});
  const admin = async () => {
    const r = await post('/admin');
    if (await r.text() === 'ok') { stopped.current = true; setGone('PC Check has opened again as administrator. You can close this window.'); }
  };

  if (gone) return <AppShell contentPadding={6}><EmptyState title="Nothing more to do here" description={gone} headingLevel={1} /></AppShell>;

  const risks = report?.security.length, tips = report?.speed.length, busy = state.running, watch = state.mode === 'watch';
  const nav = (
    <SideNav header={<SideNavHeading heading="PC Check" />}>
      <SideNavSection title="Pages" isHeaderHidden>
        {pages.map(([id, label]) => (
          <SideNavItem key={id} label={label} isSelected={page === id} onClick={() => setPage(id)}
            endContent={id === 'security' && risks ? <Badge variant={report.security[0].level === 'danger' ? 'error' : 'warning'} label={risks} /> : id === 'speed' && tips ? <Badge label={tips} /> : undefined} />
        ))}
      </SideNavSection>
    </SideNav>
  );
  const checks = page === 'overview' || page === 'security' || page === 'speed';
  return (
    <AppShell sideNav={nav} contentPadding={6}>
      <PageGuard key={page}><VStack gap={6} maxWidth={1040} style={{marginInline: 'auto'}}>
        {checks && <>
          <HStack gap={3} hAlign="between" vAlign="center" wrap="wrap">
            <VStack gap={1}>
              <Heading level={1}>{pages.find(p => p[0] === page)[1]}</Heading>
              {report && <Text type="supporting">{[report.model, report.os].filter(Boolean).join(', ')}. Checked {report.time}.</Text>}
            </VStack>
            <HStack gap={2}>
              {page === 'security' && <Button label="Watch for 10 minutes" isDisabled={busy} onClick={() => scan('watch')} />}
              <Button variant="primary" label="Check again" isDisabled={busy} onClick={() => scan('quick')} />
            </HStack>
          </HStack>
          {busy && (
            <Card>
              <VStack gap={3}>
                <ProgressBar label={state.step} value={state.progress * 100} />
                <Text type="supporting">{watch ? 'Keep this window open and leave the PC alone, so anything that hides while you work can show itself.' : 'This takes under a minute.'}</Text>
                {watch && state.progress < 0.62 && <HStack><Button size="sm" label="Stop and show results" onClick={() => post('/stop')} /></HStack>}
              </VStack>
            </Card>
          )}
          {report && page !== 'speed' && <Banner {...verdict(report)} endContent={page === 'overview' && risks ? <Button size="sm" label="See details" onClick={() => setPage('security')} /> : undefined} />}
          {report && page === 'overview' && <Overview report={report} open={open} go={setPage} />}
          {report && page === 'security' && <Security report={report} open={open} admin={admin} />}
          {report && page === 'speed' && <Speed report={report} open={open} />}
        </>}
        {page === 'clean' && <CleanUp />}
        {page === 'files' && <FindFiles />}
      </VStack></PageGuard>
    </AppShell>
  );
}
