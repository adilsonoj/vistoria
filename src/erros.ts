/** Entrada ou ambiente inválido: código de saída 2. */
export class ErroUso extends Error {}
/** Domínio sem autorização: código de saída 3. */
export class ErroAutorizacao extends Error {}

export const mensagemDe = (e: unknown): string => (e instanceof Error ? e.message : String(e));
