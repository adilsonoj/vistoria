export interface Segredo {
  tipo: string;
  valor: string;
  /** Chaves feitas para ficar no navegador, como a do Google Maps. */
  publica: boolean;
}

const PADROES: { tipo: string; re: RegExp; publica?: boolean }[] = [
  { tipo: 'Chave privada', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g },
  { tipo: 'Chave secreta do Stripe', re: /\b[sr]k_live_[A-Za-z0-9]{20,}/g },
  { tipo: 'Chave pública do Stripe', re: /\bpk_live_[A-Za-z0-9]{20,}/g, publica: true },
  { tipo: 'Chave de API do Google', re: /(?<![\w-])AIza[A-Za-z0-9_-]{35}/g, publica: true },
  { tipo: 'Token do GitHub', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g },
  { tipo: 'Token do Slack', re: /(?<![\w-])xox[abprs]-[A-Za-z0-9-]{20,}/g },
  { tipo: 'Chave da Anthropic', re: /(?<![\w-])sk-ant-[A-Za-z0-9_-]{20,}/g },
  { tipo: 'Chave da OpenAI', re: /(?<![\w-])sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}/g },
  { tipo: 'Chave do SendGrid', re: /(?<![\w-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { tipo: 'Chave de acesso da AWS', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { tipo: 'Endereço de banco com senha', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/"'`]{0,100}:[^\s@/"'`]{1,200}@[^\s"'`]{1,300}/g },
];
/** Exige o miolo da chave: bibliotecas de criptografia citam só o cabeçalho. */
const CHAVE_PRIVADA_REAL = /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:\\[nr]|\s){1,4}(?:[A-Za-z0-9+/=]|\\[nr]|\s){100}/;
const JWT = /(?<![\w-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
const PREENCHIMENTO = /(.)\1{9,}|example|exemplo|placeholder|your[-_]|localhost|127\.0\.0\.1|\$\{|<[a-z]/i;

export function acharSegredos(texto: string): Segredo[] {
  const achados: Segredo[] = [];
  const vistos = new Set<string>();
  const incluir = (tipo: string, valor: string, publica: boolean) => {
    if (vistos.has(valor)) return;
    vistos.add(valor);
    achados.push({ tipo, valor, publica });
  };
  for (const { tipo, re, publica } of PADROES) {
    // Chave do Google é validada só pelo formato; as demais descartam valores de exemplo.
    for (const [valor] of texto.matchAll(re)) {
      if (tipo === 'Chave privada' ? !CHAVE_PRIVADA_REAL.test(valor) : !publica && PREENCHIMENTO.test(valor)) continue;
      incluir(tipo, valor, publica ?? false);
    }
  }
  for (const [valor] of texto.matchAll(JWT)) {
    try {
      const corpo = JSON.parse(Buffer.from(valor.split('.')[1]!, 'base64url').toString('utf8'));
      if (corpo?.role === 'service_role') incluir('Chave service_role do Supabase', valor, false);
    } catch { /* não é um JWT legível */ }
  }
  return achados;
}

export function mascararSegredo(valor: string): string {
  return `${valor.length >= 16 ? valor.slice(0, 4) : ''}… (${valor.length} caracteres)`;
}

/** Remove segredos de um trecho antes de gravá-lo como evidência. */
export function mascararTexto(texto: string): string {
  let t = texto;
  for (const { re } of PADROES) t = t.replace(re, (v) => mascararSegredo(v));
  return t
    .replace(JWT, (v) => mascararSegredo(v))
    .replace(/(:\/\/[^\s:@/]{0,100}:)[^\s@/]{1,200}@/g, '$1…@')
    .replace(/(cookie:[ \t]{0,5}[^=\s;]{1,100}=)[^;\r\n]*/gi, '$1…')
    .replace(/(authorization:[ \t]{0,5})[^\r\n]+/gi, '$1…')
    .replace(/^([ \t]{0,20}(?:export[ \t]{1,5})?[A-Z][A-Z0-9_]{0,100}[ \t]{0,5}=[ \t]{0,5})(.+)$/gm, (_m, chave: string, v: string) => {
      const limpo = v.trim().replace(/^(["'])(.*)\1$/, '$2');
      return limpo.includes('… (') || limpo === '' ? chave + limpo : chave + mascararSegredo(limpo);
    })
    .replace(/((?:password|passwd|senha|secret|token|api[_-]?key|private[_-]?key)[\w.-]{0,60}["']?\s{0,5}[:=]\s{0,5})(["'])(?!… \()[^"']*\2/gi, '$1$2…$2');
}
