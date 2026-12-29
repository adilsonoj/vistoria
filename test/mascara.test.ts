import { describe, expect, it } from 'vitest';
import { acharSegredos, mascararSegredo, mascararTexto } from '../src/mascara.js';

const STRIPE = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
const jwt = (corpo: object) => ['{"alg":"HS256","typ":"JWT"}', JSON.stringify(corpo), 'assinatura-qualquer-longa']
  .map((p) => Buffer.from(p).toString('base64url')).join('.');

describe('mascararSegredo', () => {
  it('mostra 4 caracteres e o tamanho', () => {
    expect(mascararSegredo(STRIPE)).toBe('sk_l… (32 caracteres)');
  });
  it('não mostra nada de um valor curto', () => {
    expect(mascararSegredo('admin123')).toBe('… (8 caracteres)');
  });
});

describe('mascararTexto', () => {
  it.each([
    ['variável de ambiente', 'DB_PASSWORD=super-secreta-123', 'super-secreta-123'],
    ['valor com aspas', 'export API_KEY="valor muito secreto"', 'muito secreto'],
    ['cookie', 'set-cookie: sessao=abcdef123456; Path=/', 'abcdef123456'],
    ['URL com senha', 'postgres://user:senhaforte@db:5432/x', 'senhaforte'],
    ['senha em JSON', '{"password": "minhasenha"}', 'minhasenha'],
    ['authorization', 'Authorization: Bearer abc.def.ghi', 'abc.def.ghi'],
    ['chave conhecida', `const k = "${STRIPE}"`, STRIPE],
    ['JWT', `token ${jwt({ sub: '1' })}`, jwt({ sub: '1' })],
    ['chave privada', '-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----', 'MIIabc'],
    ['chave privada cortada', '-----BEGIN PRIVATE KEY-----\nMIIabcdef', 'MIIabcdef'],
  ])('%s', (_n, texto, segredo) => {
    expect(mascararTexto(texto)).not.toContain(segredo);
  });
  it('preserva texto comum', () => {
    expect(mascararTexto('ref: refs/heads/main')).toBe('ref: refs/heads/main');
  });
});

describe('acharSegredos', () => {
  it('separa chave secreta de chave pública por natureza', () => {
    const r = acharSegredos(`a="${STRIPE}";b="pk_live_${'x1'.repeat(12)}";c="AIza${'a'.repeat(35)}"`);
    expect(r.map((s) => [s.tipo, s.publica])).toEqual([
      ['Chave secreta do Stripe', false], ['Chave pública do Stripe', true], ['Chave de API do Google', true],
    ]);
  });
  it('acusa JWT service_role do Supabase, mas não o anon', () => {
    expect(acharSegredos(jwt({ role: 'service_role' }))).toMatchObject([{ tipo: 'Chave service_role do Supabase', publica: false }]);
    expect(acharSegredos(jwt({ role: 'anon' }))).toEqual([]);
  });
  it('ignora exemplos e valores de preenchimento', () => {
    expect(acharSegredos('postgres://user:password@localhost/db "sk_live_xxxxxxxxxxxxxxxxxxxxxxxx"')).toEqual([]);
  });
});

describe('chave privada', () => {
  it('não acusa biblioteca que só cita o cabeçalho', () => {
    expect(acharSegredos('var a="-----BEGIN RSA PRIVATE KEY-----\\n"+b+"-----END RSA PRIVATE KEY-----"; if(x.indexOf("-----BEGIN PRIVATE KEY-----")===0){}')).toEqual([]);
  });
  it('acusa chave de verdade, inclusive com quebras escapadas', () => {
    const corpo = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'.repeat(4);
    for (const quebra of ['\n', '\\n']) expect(acharSegredos(`-----BEGIN PRIVATE KEY-----${quebra}${corpo}${quebra}-----END PRIVATE KEY-----`)).toMatchObject([{ tipo: 'Chave privada' }]);
  });
});

describe('textos hostis não travam', () => {
  it.each([
    ['JWT', '-eyJ'.repeat(250_000)], ['palavra longa', 'a'.repeat(1_000_000)], ['linhas vazias', '\n'.repeat(1_000_000)],
    ['chaves repetidas', '-sk-ant-'.repeat(120_000)], ['endereços', 'postgres://a:'.repeat(80_000)], ['cookies', 'cookie: '.repeat(120_000)], ['atribuições', 'A'.repeat(500_000) + ' ='],
  ])('%s', (_n, texto) => {
    const t = Date.now();
    acharSegredos(texto);
    mascararTexto(texto);
    expect(Date.now() - t).toBeLessThan(1500);
  });
});
