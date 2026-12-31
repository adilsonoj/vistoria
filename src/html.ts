import { Tokenizer, TokenizerMode } from 'parse5';

export interface Tag { nome: string; attrs: Record<string, string> }

/** Conteúdo que o navegador lê como texto, sem procurar tags dentro. */
const MODOS: Record<string, Tokenizer['state']> = {
  script: TokenizerMode.SCRIPT_DATA, plaintext: TokenizerMode.PLAINTEXT, title: TokenizerMode.RCDATA, textarea: TokenizerMode.RCDATA,
  style: TokenizerMode.RAWTEXT, xmp: TokenizerMode.RAWTEXT, iframe: TokenizerMode.RAWTEXT, noembed: TokenizerMode.RAWTEXT, noframes: TokenizerMode.RAWTEXT,
};

/**
 * Lê as tags com `src`, as `meta`, `link` e `script`, e o texto dos scripts da página. Não monta a árvore de
 * propósito: em uma página hostil, com tags muito aninhadas, isso travaria o processo, inclusive o Ctrl+C.
 */
export function lerHtml(html: string): { tags: Tag[]; scripts: string } {
  const tags: Tag[] = [];
  const partes: string[] = [];
  let noScript = false;
  const nada = () => {};
  const texto = ({ chars }: { chars: string }) => { if (noScript) partes.push(chars); };
  const t = new Tokenizer({ sourceCodeLocationInfo: false }, {
    onStartTag({ tagName: nome, attrs: lista }) {
      if (Object.hasOwn(MODOS, nome)) t.state = MODOS[nome]!;
      const src = lista.some((a) => a.name === 'src');
      noScript = nome === 'script' && !src;
      if (src || nome === 'meta' || nome === 'link' || nome === 'script') tags.push({ nome, attrs: Object.fromEntries(lista.map((a) => [a.name, a.value])) });
    },
    onEndTag() { if (noScript) partes.push('\n'); noScript = false; },
    onCharacter: texto, onWhitespaceCharacter: texto, onNullCharacter: nada, onComment: nada, onDoctype: nada, onEof: nada,
  });
  t.write(html, true);
  return { tags, scripts: partes.join('') };
}
