import {useCallback, useEffect, useRef, useState} from 'react';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {Divider} from '@astryxdesign/core/Divider';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Selector} from '@astryxdesign/core/Selector';
import {Table, useTableSelection, useTableSelectionState} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {VStack} from '@astryxdesign/core/VStack';
import {useToast} from '@astryxdesign/core/Toast';
import {count, date, get, post, size} from './api';

// The list of files is built once, then every search is answered from memory.
function useIndex() {
  const [ix, setIx] = useState({building: true, count: 0});
  const t = useRef();
  const poll = useCallback(async () => {
    clearTimeout(t.current);
    const s = await get('/index').catch(() => null);
    if (s) setIx(s);
    if (!s || s.building) t.current = setTimeout(poll, 500);
  }, []);
  const start = useCallback(async q => { await post('/index', q); setIx(s => ({...s, building: true, count: 0})); poll(); }, [poll]);
  useEffect(() => { start({}); return () => clearTimeout(t.current); }, [start]);
  return [ix, start];
}

const Building = ({n, all}) => <Card><VStack gap={2}><ProgressBar label={all ? 'Listing every file on this PC' : 'Listing your files'} isIndeterminate /><Text type="supporting" hasTabularNumbers>{count(n, 'file')} so far. {all ? 'The whole PC can take a few minutes. After that, searching is instant.' : 'This is only needed once each time you open PC Check.'}</Text></VStack></Card>;

function FileTable({query, built, usedLabel, empty}) {
  const toast = useToast();
  const [res, setRes] = useState(null);
  const [limit, setLimit] = useState(100);
  const [keys, setKeys] = useState(new Set());
  const [ask, setAsk] = useState(null); // 'bin' or 'forever'
  const [working, setWorking] = useState(false);
  const [problem, setProblem] = useState(null);
  const q = JSON.stringify(query);

  useEffect(() => { setLimit(100); setKeys(new Set()); }, [q, built]);
  useEffect(() => {
    const c = new AbortController();
    const t = setTimeout(() => get('/search', {...JSON.parse(q), limit}, c.signal).then(setRes).catch(() => {}), 80);
    return () => { clearTimeout(t); c.abort(); };
  }, [q, limit, built]);

  const rows = (res?.rows ?? []).map(r => ({...r, key: String(r.id)}));
  const {selectionConfig} = useTableSelectionState({data: rows, idKey: 'key', selectedKeys: keys, setSelectedKeys: setKeys, getIsItemSelectable: r => r.cls < 2});
  const selection = useTableSelection({...selectionConfig, getRowLabel: r => r.name});
  const picked = rows.filter(r => keys.has(r.key));
  const bytes = picked.reduce((n, r) => n + (r.cloud ? 0 : r.size), 0);
  const apps = picked.filter(r => r.cls === 1).length, drive = picked.filter(r => r.oneDrive).length;

  const remove = async forever => {
    setWorking(true);
    const r = await post('/delete', {}, {gen: res.gen, ids: picked.map(p => p.id), forever}).then(x => x.json()).catch(() => ({error: 'PC Check stopped answering. Look in the folder to see what was deleted.'}));
    setWorking(false); setAsk(null);
    if (r.error) return setProblem([r.error]);
    setProblem(r.failed.length ? r.failed : null);
    setKeys(new Set());
    const out = new Set(r.gone);
    setRes(s => ({...s, rows: s.rows.filter(x => !out.has(x.id)), count: s.count - out.size, bytes: s.bytes - r.bytes}));
    if (r.done) toast({body: forever ? `Deleted ${count(r.done, 'file')} and freed ${size(r.bytes)}.` : `Moved ${count(r.done, 'file')} to the Recycle Bin. Empty it to free ${size(r.bytes)}.`});
  };
  const names = picked.slice(0, 5).map(p => p.name).join(', ') + (picked.length > 5 ? ` and ${picked.length - 5} more` : '');
  const warn = (apps ? ` ${count(apps, 'file')} here ${apps === 1 ? 'belongs' : 'belong'} to an app, which may stop working properly.` : '') + (drive ? ` ${count(drive, 'file')} ${drive === 1 ? 'is' : 'are'} in OneDrive, so ${drive === 1 ? 'it' : 'they'} will disappear from your other devices too.` : '');

  if (!res) return null;
  return (
    <VStack gap={3}>
      {problem && <Banner status="warning" title={problem.length === 1 ? '1 problem' : `${problem.length} files weren't deleted`} isDismissable onDismiss={() => setProblem(null)}><VStack gap={1}>{problem.slice(0, 20).map((p, i) => <Text key={i} wordBreak="break-word">{p}</Text>)}</VStack></Banner>}
      <HStack gap={2} hAlign="between" vAlign="center" wrap="wrap" minHeight={36}>
        <Text hasTabularNumbers>{picked.length ? `${count(picked.length, 'file')} chosen, ${size(bytes)}` : `${count(res.count, 'file')}, ${size(res.bytes)} in total`}</Text>
        {picked.length > 0 && <HStack gap={2}>
          <Button size="sm" variant="ghost" label="Clear choice" onClick={() => setKeys(new Set())} />
          <Button size="sm" variant="primary" label="Move to Recycle Bin" onClick={() => setAsk('bin')} />
          <Button size="sm" variant="destructive" label="Delete for good" isDisabled={apps > 0} tooltip={apps ? 'Files that belong to apps can only go to the Recycle Bin' : undefined} onClick={() => setAsk('forever')} />
        </HStack>}
      </HStack>
      <Table data={rows} idKey="key" density="compact" hasHover plugins={{selection}} emptyState={<EmptyState isCompact title={empty[0]} description={empty[1]} />} columns={[
        {key: 'name', header: 'Name', renderCell: r => (
          <VStack gap={0.5}>
            <HStack gap={2} vAlign="center"><Text wordBreak="break-word" maxLines={1}>{r.name}</Text>{r.cls === 1 && <Badge label="App file" />}{r.cls === 2 && <Badge label="Protected" />}{r.cloud && <Badge variant="info" label="Online only" />}</HStack>
            <Text type="supporting" maxLines={1} wordBreak="break-all">{r.folder}</Text>
          </VStack>)},
        {key: 'used', header: usedLabel ?? 'Changed', width: {type: 'pixel', value: 130}, renderCell: r => <Text hasTabularNumbers>{date(usedLabel ? r.used : r.mod)}</Text>},
        {key: 'size', header: 'Size', align: 'end', width: {type: 'pixel', value: 100}, renderCell: r => <Text hasTabularNumbers>{size(r.size)}</Text>},
        {key: 'show', header: 'Folder', align: 'end', width: {type: 'pixel', value: 110}, renderCell: r => <Button size="sm" variant="ghost" label={`Show ${r.name} in its folder`} onClick={() => post('/reveal', {id: r.id, gen: res.gen})}>Show</Button>},
      ]} />
      {res.count > rows.length && rows.length < 2000 && <HStack><Button size="sm" label={`Show more (${rows.length} of ${res.count.toLocaleString('en-GB')})`} onClick={() => setLimit(limit + 200)} /></HStack>}
      <AlertDialog isOpen={ask === 'bin'} onOpenChange={o => !o && setAsk(null)} title={`Move ${count(picked.length, 'file')} to the Recycle Bin?`} description={`${names}.${warn} You can restore them from the Recycle Bin until you empty it.`} actionLabel="Move to Recycle Bin" actionVariant="primary" isActionLoading={working} onAction={() => remove(false)} width={480} />
      <AlertDialog isOpen={ask === 'forever'} onOpenChange={o => !o && setAsk(null)} title={`Delete ${count(picked.length, 'file')} for good?`} description={`${names}.${warn} This frees ${size(bytes)} now and can't be undone.`} actionLabel="Delete for good" isActionLoading={working} onAction={() => remove(true)} width={480} />
    </VStack>
  );
}

const kinds = [['any', 'Any type'], ['video', 'Videos'], ['image', 'Pictures'], ['audio', 'Music and audio'], ['document', 'Documents'], ['archive', 'Zip and archives'], ['installer', 'Installers and disk images']].map(([value, label]) => ({value, label}));
const sizes = [['0', 'Any size'], [String(100 * 2 ** 20), 'Over 100 MB'], [String(2 ** 30), 'Over 1 GB']].map(([value, label]) => ({value, label}));
const sorts = [['size', 'Largest first'], ['new', 'Newest first'], ['old', 'Oldest first'], ['name', 'By name']].map(([value, label]) => ({value, label}));

export function FindFiles() {
  const [ix, start] = useIndex();
  const [text, setText] = useState(''), [kind, setKind] = useState('any'), [min, setMin] = useState('0'), [sort, setSort] = useState('size'), [where, setWhere] = useState('mine');
  const look = v => { setWhere(v); if (v === 'all' && !ix.all) start({all: 1}); };
  const query = {q: text, kind, min, sort, ...(where === 'all' && {all: 1})};
  return (
    <>
      <HStack gap={3} hAlign="between" vAlign="center" wrap="wrap">
        <VStack gap={1}><Heading level={1}>Find files</Heading>{ix.ready && !ix.building && <Text type="supporting">{count(ix.files, 'file')} listed in {ix.seconds < 1 ? 'under a second' : count(Math.round(ix.seconds), 'second')}.</Text>}</VStack>
        <Button label="Refresh the list" isDisabled={ix.building} onClick={() => start({again: 1})} />
      </HStack>
      {ix.building ? <Building n={ix.count} all={where === 'all'} /> : <>
        <VStack gap={3}>
          <TextInput label="Search by name" type="search" size="lg" startIcon="search" placeholder="Part of a name, or an ending such as .mp4" value={text} onChange={setText} hasClear hasAutoFocus />
          <HStack gap={3} vAlign="end" wrap="wrap">
            <Selector label="Type" options={kinds} value={kind} onChange={setKind} width={200} />
            <Selector label="Size" options={sizes} value={min} onChange={setMin} width={150} />
            <Selector label="Order" options={sorts} value={sort} onChange={setSort} width={160} />
            <SegmentedControl label="Where to look" value={where} onChange={look}><SegmentedControlItem value="mine" label="My files" /><SegmentedControlItem value="all" label="Whole PC" /></SegmentedControl>
          </HStack>
          {where === 'all' && <Text type="supporting">Protected files belong to Windows, installed programs or other people. You can see them, but PC Check won't delete them.</Text>}
        </VStack>
        <FileTable query={query} built={ix.built} empty={['No files match', 'Try a shorter name, or look in the whole PC.']} />
      </>}
    </>
  );
}

function Caches() {
  const toast = useToast();
  const [items, setItems] = useState(null), [on, setOn] = useState(new Set()), [ask, setAsk] = useState(false), [busy, setBusy] = useState(false), [notes, setNotes] = useState([]);
  const load = useCallback(() => { setItems(null); setOn(new Set()); return get('/clean').then(setItems).catch(() => setItems([])); }, []);
  useEffect(() => { load(); }, [load]);
  const picked = (items ?? []).filter(i => on.has(i.id) && !i.blocked), bytes = picked.reduce((n, i) => n + i.size, 0);
  const run = async () => {
    setBusy(true);
    const r = await post('/clean', {}, picked.map(i => i.id)).then(x => x.json()).catch(() => null);
    setBusy(false); setAsk(false);
    if (r) {
      setNotes([...r.notes, ...(r.kept ? [`${count(r.kept, 'file')} ${r.kept === 1 ? 'was' : 'were'} in use, so ${r.kept === 1 ? 'it was' : 'they were'} kept.`] : [])]);
      toast({body: `Cleared ${count(r.files, 'file')} and freed ${size(r.bytes)}.`});
    } else setNotes(['PC Check stopped answering, so some files may not have been cleared.']);
    load();
  };
  return (
    <VStack gap={3}>
      <HStack gap={3} hAlign="between" vAlign="center" wrap="wrap">
        <Heading level={2}>Caches and temporary files</Heading>
        <HStack gap={2}><Button label="Refresh" isDisabled={!items} onClick={load} /><Button variant="primary" label={picked.length ? `Clear ${size(bytes)}` : 'Clear'} isDisabled={!picked.length} onClick={() => setAsk(true)} /></HStack>
      </HStack>
      {notes.length > 0 && <Banner status="info" title="Some things were kept" description={notes.join(' ')} isDismissable onDismiss={() => setNotes([])} />}
      {!items ? <ProgressBar label="Measuring" isIndeterminate /> : !items.length ? <EmptyState isCompact title="Nothing to clear" description="There are no caches or temporary files worth removing." /> :
        <VStack gap={3}>{items.map((i, n) => (
          <VStack gap={3} key={i.id}>
            {n > 0 && <Divider />}
            <HStack gap={4} hAlign="between" vAlign="center">
              <CheckboxInput label={i.name} description={i.blocked || i.info} isDisabled={!!i.blocked} value={on.has(i.id) && !i.blocked} onChange={v => setOn(s => { const c = new Set(s); v ? c.add(i.id) : c.delete(i.id); return c; })} />
              <VStack hAlign="end"><Text hasTabularNumbers weight="semibold">{size(i.size)}</Text><Text type="supporting" hasTabularNumbers textWrap="nowrap">{count(i.files, 'file')}</Text></VStack>
            </HStack>
          </VStack>))}
        </VStack>}
      <AlertDialog isOpen={ask} onOpenChange={o => !o && setAsk(false)} title={`Clear ${size(bytes)}?`} description={`${picked.map(i => i.name).join(', ')}. These files are deleted for good and don't go to the Recycle Bin.${picked.some(i => i.id === 'bin') ? ' That includes everything now in the Recycle Bin.' : ''}`} actionLabel="Clear" isActionLoading={busy} onAction={run} width={480} />
    </VStack>
  );
}

const months = [['3', '3 months'], ['6', '6 months'], ['12', '1 year'], ['24', '2 years']].map(([value, label]) => ({value, label}));

export function CleanUp() {
  const [ix] = useIndex();
  const [unused, setUnused] = useState('6');
  return (
    <>
      <Heading level={1}>Clean up</Heading>
      <Caches />
      <VStack gap={3}>
        <HStack gap={3} hAlign="between" vAlign="end" wrap="wrap">
          <VStack gap={1} maxWidth={640}>
            <Heading level={2}>{ix.opens ? "Files you haven't opened" : "Files that haven't changed"}</Heading>
            <Text type="supporting">{ix.opens ? 'Your own files over 10 MB, largest first.' : "Your own files over 10 MB, largest first. Windows isn't noting when files are opened on this PC, so this goes by when they were last changed or added. You may still be using some of them."}</Text>
          </VStack>
          <Selector label="For at least" options={months} value={unused} onChange={setUnused} width={140} />
        </HStack>
        {ix.building ? <Building n={ix.count} /> : <FileTable query={{kind: 'any', min: 10 * 2 ** 20, sort: 'size', unused}} built={ix.built} usedLabel={ix.opens ? 'Last used' : 'Last changed'} empty={['Nothing here', 'You have no large files that old.']} />}
      </VStack>
    </>
  );
}
