const key = new URLSearchParams(location.search).get('t');
export const url = (path, q = {}) => path + '?' + new URLSearchParams({...q, t: key});
export const post = (path, q, body) => fetch(url(path, q), {method: 'POST', body: body && JSON.stringify(body)});
export async function get(path, q, signal) {
  const r = await fetch(url(path, q), {signal});
  if (!r.ok) throw new Error(String(r.status));
  return r.json();
}
export const size = b => b >= 2 ** 30 ? (b / 2 ** 30).toFixed(1) + ' GB' : b >= 2 ** 20 ? Math.round(b / 2 ** 20) + ' MB' : b >= 1024 ? Math.round(b / 1024) + ' KB' : b + ' bytes';
export const mem = mb => size(mb * 2 ** 20);
export const date = s => s ? new Date(s * 1000).toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric'}) : 'Unknown';
export const count = (n, one, many = one + 's') => `${n.toLocaleString('en-GB')} ${n === 1 ? one : many}`;
