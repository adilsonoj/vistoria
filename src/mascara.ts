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
  { tipo: 'Chave de API do Google', re: /\bAIza[A-Za-z0-9_-]{35}/g, publica: true },
  { tipo: 'Token do GitHub', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g },
  { tipo: 'Token do Slack', re: /\bxox[abprs]-[A-Za-z0-9-]{20,}/g },
  { tipo: 'Chave da Anthropic', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { tipo: 'Chave da OpenAI', re: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}/g },
  { tipo: 'Chave do SendGrid', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { tipo: 'Chave de acesso da AWS', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { tipo: 'Endereço de banco com senha', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/"'`]*:[^\s@/"'`]+@[^\s"'`]+/g },
];
const JWT = /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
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
    for (const [valor] of texto.matchAll(re)) if (publica || !PREENCHIMENTO.test(valor)) incluir(tipo, valor, publica ?? false);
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
    .replace(/(:\/\/[^\s:@/]*:)[^\s@/]+@/g, '$1…@')
    .replace(/((?:set-)?cookie:\s*[^=\s;]+=)[^;\r\n]*/gi, '$1…')
    .replace(/((?:proxy-)?authorization:\s*)[^\r\n]+/gi, '$1…')
    .replace(/^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=\s*)(.+)$/gm, (_m, chave: string, v: string) => {
      const limpo = v.trim().replace(/^(["'])(.*)\1$/, '$2');
      return limpo.includes('… (') || limpo === '' ? chave + limpo : chave + mascararSegredo(limpo);
    })
    .replace(/(["']?[\w.-]*(?:password|passwd|senha|secret|token|api[_-]?key|private[_-]?key)[\w.-]*["']?\s*[:=]\s*)(["'])(?!… \()[^"']*\2/gi, '$1$2…$2');
}
