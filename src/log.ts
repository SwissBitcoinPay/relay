// Application log: one JSON object per line on stdout. Callers pass only technical facts (event
// names, error codes, counts). Never a packet, token, session, invoice, secret, key or address.
export const log = (o: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), ...o }));
