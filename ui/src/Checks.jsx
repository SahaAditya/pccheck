import {useState} from 'react';
import {Badge} from '@astryxdesign/core/Badge';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Collapsible} from '@astryxdesign/core/Collapsible';
import {Divider} from '@astryxdesign/core/Divider';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Grid} from '@astryxdesign/core/Grid';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {List, ListItem} from '@astryxdesign/core/List';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {Table} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {VStack} from '@astryxdesign/core/VStack';
import {count, mem, post} from './api';

const riskTag = {danger: ['error', 'Act on this'], check: ['warning', 'Worth checking'], info: ['neutral', 'For your information']};
const tipTag = {danger: ['error', 'Do this first'], check: ['info', 'Recommended'], info: ['neutral', 'Optional']};

const lasted = s => s >= 60 ? count(Math.round(s / 60), 'minute') : count(s, 'second');

export function verdict(r) {
  const bad = r.security.filter(f => f.level === 'danger').length, other = r.security.length - bad;
  if (bad) return {status: 'error', title: bad === 1 ? '1 thing looks dangerous' : `${bad} things look dangerous`, description: 'Open each one to see why and what to do.'};
  if (other) return {status: 'warning', title: `${count(other, 'thing')} worth checking`, description: 'These can be harmless. Open each one to see if you recognise it.'};
  return {status: 'success', title: 'Nothing suspicious found', description: `Checked ${count(r.procCount, 'program')}, ${count(r.connCount, 'connection')} and ${count(r.taskCount, 'scheduled task')} over ${lasted(r.seconds)}.`};
}

function Finding({f, tags, open, isOpen}) {
  const [variant, label] = tags[f.level];
  return (
    <Collapsible defaultIsOpen={isOpen} trigger={<HStack gap={2} vAlign="center" wrap="wrap"><Text weight="semibold">{f.title}</Text><Badge variant={variant} label={label} /></HStack>}>
      <VStack gap={3} paddingBlockStart={2} paddingBlockEnd={3} maxWidth={720}>
        <Text as="p">{f.why}</Text>
        {f.evidence?.length > 0 && <List density="compact" listStyle="disc">{f.evidence.map((e, i) => <ListItem key={i} label={<Text type="supporting" wordBreak="break-word">{e}</Text>} />)}</List>}
        <Text as="p"><Text weight="semibold">What to do: </Text>{f.todo}</Text>
        {f.path && <Text type="code" wordBreak="break-all">{f.path}</Text>}
        <HStack gap={2} wrap="wrap">
          {f.open && <Button size="sm" label={f.openText} onClick={() => open(f.open)} />}
          {f.path && <Button size="sm" label="Show the file" onClick={() => post('/reveal', {path: f.path})} />}
          {f.hash && <Button size="sm" label="Look it up on VirusTotal" tooltip="Sends only the file's fingerprint, not the file" onClick={() => post('/lookup', {hash: f.hash})} />}
        </HStack>
      </VStack>
    </Collapsible>
  );
}

function Findings({items, tags, open, empty}) {
  if (!items.length) return <EmptyState isCompact title={empty[0]} description={empty[1]} />;
  return <VStack gap={2}>{items.map((f, i) => <VStack gap={2} key={f.title + f.path}>{i > 0 && <Divider />}<Finding f={f} tags={tags} open={open} isOpen={i === 0} /></VStack>)}</VStack>;
}

const power = {best: 'Best performance', better: 'Better performance', balanced: 'Balanced', efficient: 'Power saving'};

export function Overview({report: r, open, go}) {
  const used = r.diskTotal ? 100 * (1 - r.diskFree / r.diskTotal) : 0;
  const stats = [
    ['Memory', `${r.mem}%`, r.mem, `of ${Math.round(r.ram)} GB in use`, r.mem >= 80],
    ['Processor', `${Math.round(r.cpu)}%`, r.cpu, `average over ${lasted(r.seconds)}`, r.cpu >= 80],
    ['Disk', `${Math.round(r.diskFree)} GB`, used, `free of ${Math.round(r.diskTotal)} GB`, used >= 85],
  ];
  return (
    <>
      <Grid columns={{minWidth: 220, max: 3}} gap={4}>
        {stats.map(([name, value, pct, note, high]) => (
          <Card key={name}>
            <VStack gap={2}>
              <Text type="supporting">{name}</Text>
              <HStack gap={2} vAlign="end"><Heading level={2}>{value}</Heading><Text type="supporting">{note}</Text></HStack>
              <ProgressBar label={`${name} used`} isLabelHidden value={pct} variant={high ? 'warning' : 'accent'} />
            </VStack>
          </Card>
        ))}
      </Grid>
      <Text type="supporting">Power mode: {power[r.power] ?? 'not readable'}{r.battery >= 0 ? `. Battery ${r.battery}%${r.onBattery ? ', not plugged in' : ''}.` : '.'}</Text>
      <VStack gap={3}>
        <HStack hAlign="between" vAlign="center"><Heading level={2}>Make it smoother</Heading>{r.speed.length > 3 && <Button size="sm" variant="ghost" label={`See all ${r.speed.length}`} onClick={() => go('speed')} />}</HStack>
        <Findings items={r.speed.slice(0, 3)} tags={tipTag} open={open} empty={['No changes needed', 'Your PC is set up well.']} />
      </VStack>
      <VStack gap={3}>
        <Heading level={2}>Free up space</Heading>
        <HStack gap={2} wrap="wrap"><Button label="Clear caches and temporary files" onClick={() => go('clean')} /><Button label="Find my largest files" onClick={() => go('files')} /></HStack>
      </VStack>
    </>
  );
}

function asText(r) {
  const out = [`PC Check report, ${r.time}`, `${r.model}, ${r.os}, ${r.cpuName}`, `Memory ${r.mem}% of ${Math.round(r.ram)} GB, processor ${Math.round(r.cpu)}%, disk ${Math.round(r.diskFree)} GB free`, ''];
  for (const [name, list, tags] of [['SECURITY', r.security, riskTag], ['SPEED', r.speed, tipTag]]) {
    out.push(name);
    if (!list.length) out.push('Nothing found');
    for (const f of list) {
      out.push(`[${tags[f.level][1]}] ${f.title}`, `  ${f.why}`, ...(f.evidence ?? []).map(e => `  - ${e}`), `  What to do: ${f.todo}`);
      if (f.path) out.push(`  File: ${f.path}`);
      if (f.hash) out.push(`  SHA-256: ${f.hash}`);
    }
    out.push('');
  }
  out.push('NOT CHECKED', ...(r.limits.length ? r.limits : ['Everything could be read']), '', 'PROGRAMS');
  for (const p of r.groups) out.push(`${p.name} (${p.count})  ${mem(p.mem)}  ${p.cpu.toFixed(1)}%  ${p.sig}  ${p.signer}  ${p.path}`);
  return out.join('\r\n');
}

function save(r) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([asText(r)], {type: 'text/plain'}));
  a.download = 'PC Check report.txt';
  a.click();
}

export function Security({report: r, open, admin}) {
  return (
    <>
      <Findings items={r.security} tags={riskTag} open={open} empty={['No warning signs', 'No mining programs, disguised programs or suspicious startup items.']} />
      <Divider />
      <VStack gap={3} maxWidth={720}>
        <Heading level={2}>What this can't tell you</Heading>
        <Text as="p">PC Check looks for known signs. It isn't an antivirus, and a clean result doesn't prove a PC is clean. Some miners only run when the PC is idle. To catch those, use “Watch for 10 minutes”.</Text>
        {r.limits.length > 0 && <><Text as="p">It couldn't check:</Text><List density="compact" listStyle="disc">{r.limits.map(l => <ListItem key={l} label={<Text wordBreak="break-word">{l}</Text>} />)}</List></>}
        <HStack gap={2} wrap="wrap">
          {!r.admin && <Button label="Check again as administrator" onClick={admin} />}
          <Button label="Open Windows Security" onClick={() => open('security')} />
          <Button label="Save this report" onClick={() => save(r)} />
        </HStack>
      </VStack>
    </>
  );
}

const maker = p => p.sig === 'ok' ? p.signer || 'Signed' : {store: 'Microsoft Store app', none: 'Not signed', bad: 'Invalid signature'}[p.sig] ?? 'Signature not readable';
const num = (key, header, show) => ({key, header, align: 'end', renderCell: p => <Text hasTabularNumbers>{show(p[key])}</Text>});

export function Speed({report: r, open}) {
  const [all, setAll] = useState(false);
  const rows = (all ? r.groups : r.groups.slice(0, 10)).map((g, i) => ({...g, id: String(i)}));
  const starts = (r.startups ?? []).filter(s => s.Enabled).map((s, i) => ({...s, id: String(i)}));
  return (
    <>
      <Findings items={r.speed} tags={tipTag} open={open} empty={['No changes needed', 'Your PC is set up well.']} />
      <VStack gap={3}>
        <Heading level={2}>What's using your PC</Heading>
        <Table data={rows} idKey="id" density="compact" columns={[
          {key: 'name', header: 'Program', renderCell: p => <VStack><Text>{p.name}{p.count > 1 ? ` (${p.count})` : ''}</Text><Text type="supporting">{maker(p)}</Text></VStack>},
          num('mem', 'Memory', mem), num('cpu', 'Processor', v => v.toFixed(1) + '%'), num('gpu', 'Graphics', v => v.toFixed(1) + '%'),
        ]} />
        {r.groups.length > 10 && <HStack><Button size="sm" label={all ? 'Show the top 10' : `Show all ${r.groups.length}`} onClick={() => setAll(!all)} /></HStack>}
      </VStack>
      <VStack gap={3}>
        <HStack hAlign="between" vAlign="center"><Heading level={2}>Starts when you sign in</Heading><Button size="sm" label="Open startup apps" onClick={() => open('startup')} /></HStack>
        {starts.length ? <List hasDividers>{starts.map(s => <ListItem key={s.id} label={s.Name} description={<Text type="supporting" wordBreak="break-all">{s.Command}</Text>} />)}</List> : <Text>Nothing is set to start by itself.</Text>}
      </VStack>
    </>
  );
}
