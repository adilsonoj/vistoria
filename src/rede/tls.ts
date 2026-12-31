import tls from 'node:tls';

/**
 * Aceita versões e cifras antigas e qualquer certificado. O padrão do Node recusa TLS 1.0 e 1.1, e um servidor
 * assim pareceria fora do ar em vez de inseguro. O certificado é avaliado à parte.
 */
export const TLS_PERMISSIVO = { rejectUnauthorized: false, minVersion: 'TLSv1', ciphers: `${tls.DEFAULT_CIPHERS}:@SECLEVEL=0` } as const satisfies tls.ConnectionOptions;
