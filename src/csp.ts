type Politica = Map<string, string[]>;

/** Fontes que liberam qualquer endereço. */
const QUALQUER = /^(\*|\*:\*|https?:|data:|https?:\/\/\*(:\*)?)$/;

/** Vírgula separa políticas, e o navegador aplica todas. Em cada uma, só vale a primeira diretiva de cada nome. */
export function lerCsp(texto: string): Politica[] {
  return texto.split(',').map((p) => {
    const politica: Politica = new Map();
    for (const d of p.split(';')) {
      const [nome, ...fontes] = d.trim().toLowerCase().split(/\s+/);
      if (nome && !politica.has(nome)) politica.set(nome, fontes);
    }
    return politica;
  }).filter((p) => p.size > 0);
}

/** true quando um script injetado, na página ou de qualquer endereço, seria barrado. */
export function restringeScripts(p: Politica): boolean {
  const fontes = p.get('script-src-elem') ?? p.get('script-src') ?? p.get('default-src');
  if (!fontes) return false;
  const estrita = fontes.includes("'strict-dynamic'");
  // Com nonce, hash ou strict-dynamic, o navegador ignora o unsafe-inline.
  const ignoraInline = estrita || fontes.some((f) => /^'(nonce|sha256|sha384|sha512)-/.test(f));
  if (fontes.includes("'unsafe-inline'") && !ignoraInline) return false;
  return estrita || !fontes.some((f) => QUALQUER.test(f));
}

/** Se a página pode ser aberta em iframe por qualquer site, ou undefined quando a política não trata disso. */
export function iframeAberto(p: Politica): boolean | undefined {
  return p.get('frame-ancestors')?.some((f) => QUALQUER.test(f));
}
