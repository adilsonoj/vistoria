import { describe, expect, it } from 'vitest';
import { lerHtml } from '../src/html.js';

describe('lerHtml', () => {
  it('lê as tags úteis, com atributos em qualquer formato', () => {
    const { tags } = lerHtml('<META Name=referrer CONTENT="x"><div><img src=/a.png></div><link rel=\'stylesheet\' href="/a?b=1&amp;c=2">');
    expect(tags).toEqual([
      { nome: 'meta', attrs: { name: 'referrer', content: 'x' } },
      { nome: 'img', attrs: { src: '/a.png' } },
      { nome: 'link', attrs: { rel: 'stylesheet', href: '/a?b=1&c=2' } },
    ]);
  });
  it('junta o texto dos scripts da página, sem os externos', () => {
    expect(lerHtml('<script>var a = "<b>";</script><p>fora</p><script src="/x.js">ignorado</script><script>var c;</script>').scripts).toBe('var a = "<b>";\nvar c;\n');
  });
  it('ignora tags em comentários, textos e scripts', () => {
    expect(lerHtml('<!-- <script src="/a.js"></script> --><textarea><img src="/b"></textarea><script>"<img src=/c>"</script>').tags).toEqual([{ nome: 'script', attrs: {} }]);
  });
  it.each([
    ['tags abertas', '<div>'.repeat(1_000_000)],
    ['tags mal fechadas', '<b>'.repeat(600_000) + '</i>'.repeat(600_000)],
    ['atributos', `<a ${Array.from({ length: 500_000 }, (_, i) => `a${i}`).join(' ')}>`],
    ['aspas abertas', '<a "'.repeat(1_000_000)],
  ])('página hostil não trava: %s', (_n, html) => {
    const t = Date.now();
    lerHtml(html);
    expect(Date.now() - t).toBeLessThan(3000);
  });
});
