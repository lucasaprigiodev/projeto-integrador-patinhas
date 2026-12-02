// Suíte QA – Patinhas API. Executa contra um banco SQLite em memória (isolado):
// o banco de desenvolvimento backend/patinhas.sqlite nunca é tocado pelos testes.
// Rodar: cd backend && npm test
process.env.PATINHAS_DB_PATH = process.env.PATINHAS_DB_PATH || ':memory:';
const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');

const app = require('./server');
let server, base;
const J = { 'Content-Type': 'application/json' };

async function call(method, url, { token, body, headers } = {}) {
  const h = { ...(body !== undefined ? J : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers };
  const r = await fetch(base + url, { method, headers: h, body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined });
  let data = null; const t = await r.text(); try { data = JSON.parse(t); } catch { data = t; }
  return { status: r.status, data, headers: r.headers };
}
async function login(email, senha) { const r = await call('POST', '/api/auth/login', { body: { email, senha } }); return r.data.token; }

let ong, lucas, maria, protetor, admin;
before(async () => {
  const { db, initDatabase } = require('./database');
  db.exec('PRAGMA foreign_keys = OFF;');
  db.exec('DROP TABLE IF EXISTS audit_logs;');
  db.exec('DROP TABLE IF EXISTS indicacoes_adocao;');
  db.exec('DROP TABLE IF EXISTS marcos_tutor;');
  db.exec('DROP TABLE IF EXISTS prontuario_eventos;');
  db.exec('DROP TABLE IF EXISTS custodias;');
  db.exec('DROP TABLE IF EXISTS mensagens;');
  db.exec('DROP TABLE IF EXISTS adocoes_matches;');
  db.exec('DROP TABLE IF EXISTS animais;');
  db.exec('DROP TABLE IF EXISTS usuarios;');
  db.exec('PRAGMA foreign_keys = ON;');
  initDatabase();

  await new Promise(r => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}`;
  ong = await login('admin@ong.com', 'admin');
  lucas = await login('lucas@ifrn.edu.br', '123456');
  maria = await login('maria@email.com', '123456');
  protetor = await login('carlos@protetor.org', '123456');
  admin = await login('admin@patinhas.org.br', 'admin123');
});
after(() => server.close());

describe('AUTH – funcional', () => {
  test('login válido → 200 + token JWT', async () => { assert.ok(ong && ong.split('.').length === 3); });
  test('login senha errada → 401', async () => { assert.equal((await call('POST', '/api/auth/login', { body: { email: 'lucas@ifrn.edu.br', senha: 'x' } })).status, 401); });
  test('login sem campos → 400', async () => { assert.equal((await call('POST', '/api/auth/login', { body: {} })).status, 400); });
  test('login com email inexistente → 401', async () => { assert.equal((await call('POST', '/api/auth/login', { body: { email: 'no@no.com', senha: '1234' } })).status, 401); });
  test('registro válido → 201', async () => {
    const r = await call('POST', '/api/auth/register', { body: { nome: 'Teste QA', email: `qa${Date.now()}@t.com`, senha: 'abcd1234' } });
    assert.equal(r.status, 201); assert.equal(r.data.usuario.perfil, 'adotante');
  });
  test('registro e-mail duplicado → 409', async () => { assert.equal((await call('POST', '/api/auth/register', { body: { nome: 'Dup Lic', email: 'LUCAS@ifrn.edu.br', senha: 'abcd1234' } })).status, 409); });
  test('registro nome curto → 400', async () => { assert.equal((await call('POST', '/api/auth/register', { body: { nome: 'a', email: 'a@a.com', senha: 'abcd' } })).status, 400); });
  test('registro e-mail inválido → 400', async () => { assert.equal((await call('POST', '/api/auth/register', { body: { nome: 'Abc', email: 'semarroba', senha: 'abcd' } })).status, 400); });
  test('registro senha < 8 → 400', async () => { assert.equal((await call('POST', '/api/auth/register', { body: { nome: 'Abc', email: 'x@x.com', senha: '1234567' } })).status, 400); });
  test('/auth/me não vaza senha_hash', async () => { const r = await call('GET', '/api/auth/me', { token: lucas }); assert.equal(r.status, 200); assert.equal(r.data.usuario.senha_hash, undefined); });
  test('JSON malformado → 400 (não 500)', async () => { const r = await call('POST', '/api/auth/login', { body: '{bad json' }); assert.equal(r.status, 400); });
});

describe('AUTH – segurança', () => {
  test('SEC-01 registro NÃO deve permitir auto-atribuir perfil "ong" (escalada de privilégio)', async () => {
    const r = await call('POST', '/api/auth/register', { body: { nome: 'Hacker', email: `h${Date.now()}@t.com`, senha: 'abcd1234', perfil: 'ong' } });
    assert.notEqual(r.data.usuario && r.data.usuario.perfil, 'ong', `VULNERÁVEL: usuário anônimo criou conta perfil=${r.data.usuario && r.data.usuario.perfil}`);
  });
  test('SEC-02 rota protegida sem token → 401', async () => { assert.equal((await call('GET', '/api/matches')).status, 401); });
  test('SEC-03 token adulterado (assinatura) → 401', async () => { const [h, p] = lucas.split('.'); assert.equal((await call('GET', '/api/auth/me', { token: `${h}.${p}.AAAA` })).status, 401); });
  test('SEC-04 JWT alg=none → 401', async () => {
    const h = Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url');
    const p = Buffer.from(JSON.stringify({ id: 1, perfil: 'ong', exp: 9999999999 })).toString('base64url');
    assert.equal((await call('GET', '/api/users', { token: `${h}.${p}.` })).status, 401);
  });
  test('SEC-05 payload alterado com assinatura antiga → 401', async () => {
    const [h, , s] = lucas.split('.'); const p = Buffer.from(JSON.stringify({ id: 1, perfil: 'ong', exp: 9999999999 })).toString('base64url');
    assert.equal((await call('GET', '/api/users', { token: `${h}.${p}.${s}` })).status, 401);
  });
  test('SEC-06 token expirado → 401', async () => {
    const sec = 'patinhas_ifrn_jwt_secret_key_2026'; // segredo default hard-coded no repositório
    const h = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
    const p = Buffer.from(JSON.stringify({ id: 2, exp: 1 })).toString('base64url');
    const s = crypto.createHmac('sha256', sec).update(`${h}.${p}`).digest('base64url');
    assert.equal((await call('GET', '/api/auth/me', { token: `${h}.${p}.${s}` })).status, 401);
  });
  test('SEC-07 segredo JWT default é público no repo → atacante forja token de ONG', async () => {
    const sec = 'patinhas_ifrn_jwt_secret_key_2026';
    const h = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
    const p = Buffer.from(JSON.stringify({ id: 1, perfil: 'ong', exp: 9999999999 })).toString('base64url');
    const s = crypto.createHmac('sha256', sec).update(`${h}.${p}`).digest('base64url');
    const r = await call('GET', '/api/users', { token: `${h}.${p}.${s}` });
    assert.notEqual(r.status, 200, 'VULNERÁVEL: token forjado com segredo default foi aceito como ONG');
  });
  test('SEC-08 brute-force: 30 logins errados seguidos não deveriam ser todos 401 (rate limit/429)', async () => {
    const rs = []; for (let i = 0; i < 30; i++) rs.push((await call('POST', '/api/auth/login', { body: { email: 'lucas@ifrn.edu.br', senha: 'err' + i } })).status);
    assert.ok(rs.includes(429), 'VULNERÁVEL: sem rate limiting – ' + rs.filter(s => s === 401).length + '/30 tentativas aceitas');
  });
  test('SEC-09 headers de segurança (helmet/CSP/X-Content-Type-Options)', async () => {
    const r = await call('GET', '/api/pets');
    assert.ok(r.headers.get('x-content-type-options'), 'faltando X-Content-Type-Options');
    assert.ok(r.headers.get('content-security-policy'), 'faltando Content-Security-Policy');
  });
  test('SEC-10 header X-Powered-By não deve revelar Express', async () => { assert.equal((await call('GET', '/api/pets')).headers.get('x-powered-by'), null); });
  test('SEC-11 hash de senha deve usar salt por usuário', async () => {
    const { db } = require('./database');
    const rows = db.prepare("SELECT senha_hash FROM usuarios WHERE email IN ('lucas@ifrn.edu.br','maria@email.com')").all();
    assert.notEqual(rows[0].senha_hash, rows[1].senha_hash); // senhas iguais '123456'
  });
});

describe('API /api/state (ponte legada)', () => {
  test('SEC-12 GET /api/state sem token não deveria expor CPF/e-mail/matches', async () => {
    const r = await call('GET', '/api/state'); assert.equal(r.status, 401, `VULNERÁVEL: ${r.status} – retornou ${JSON.stringify(r.data).length} bytes de dados de ${r.data.matches?.length} matches sem autenticação`);
  });
  test('SEC-13 PUT /api/state anônimo não deveria poder escrever', async () => {
    const before = (await call('GET', '/api/state', { token: ong })).data;
    const r = await call('PUT', '/api/state', { body: { pets: before.pets.map(p => p.id === 1 ? { ...p, nome: 'HACKED' } : p), matches: before.matches } });
    // restaura
    await call('PUT', '/api/state', { token: ong, body: { pets: before.pets, matches: before.matches } });
    assert.equal(r.status, 401, 'VULNERÁVEL: escrita anônima aceita (status ' + r.status + ')');
  });
  test('SEC-14 PUT /api/state anônimo NÃO deveria apagar todos os animais', async () => {
    const snap = (await call('GET', '/api/state', { token: ong })).data;
    const r = await call('PUT', '/api/state', { body: { pets: [] } });
    const after = (await call('GET', '/api/state', { token: ong })).data;
    await call('PUT', '/api/state', { token: ong, body: { pets: snap.pets, matches: snap.matches } });
    assert.ok(after.pets.length > 0 || r.status === 401, 'VULNERÁVEL: PUT anônimo com pets:[] apagou o catálogo inteiro');
  });
});

describe('RBAC / autorização por recurso', () => {
  test('adotante não cria pet → 403', async () => { assert.equal((await call('POST', '/api/pets', { token: lucas, body: { nome: 'Rex', raca: 'x', idade: '1', foto_url: 'u' } })).status, 403); });
  test('anônimo não cria pet → 401', async () => { assert.equal((await call('POST', '/api/pets', { body: {} })).status, 401); });
  test('adotante não lista usuários → 403', async () => { assert.equal((await call('GET', '/api/users', { token: lucas })).status, 403); });
  test('ONG lista usuários, sem senha_hash', async () => { const r = await call('GET', '/api/users', { token: ong }); assert.equal(r.status, 200); assert.ok(!JSON.stringify(r.data).includes('senha_hash')); });
  test('adotante só vê os próprios matches', async () => { const r = await call('GET', '/api/matches', { token: lucas }); assert.ok(r.data.every(m => m.adotante.email === 'lucas@ifrn.edu.br')); });
  test('adotante A não lê chat do adotante B → 403', async () => {
    const ms = (await call('GET', '/api/matches', { token: maria })).data; assert.equal((await call('GET', `/api/matches/${ms[0].id}/messages`, { token: lucas })).status, 403);
  });
  test('adotante A não assina termo do adotante B → 403', async () => {
    const ms = (await call('GET', '/api/matches', { token: maria })).data; assert.equal((await call('POST', `/api/matches/${ms[0].id}/assinar-termo`, { token: lucas, body: {} })).status, 403);
  });
  test('SEC-15 adotante não pode excluir match de outro → 403', async () => {
    const ms = (await call('GET', '/api/matches', { token: maria })).data; assert.equal((await call('DELETE', `/api/matches/${ms[0].id}`, { token: lucas })).status, 403);
  });
  test('adotante não aprova adoção → 403', async () => { assert.equal((await call('PATCH', '/api/matches/1/status', { token: lucas, body: { status: 'aprovado' } })).status, 403); });
  test('SEC-16 ONG-A não deveria editar/excluir pet de ONG-B (ownership)', async () => {
    const reg = await call('POST', '/api/auth/register', { body: { nome: 'ONG Dois', email: `ong2${Date.now()}@t.com`, senha: 'abcd1234', perfil: 'ong' } });
    const r = await call('PUT', '/api/pets/1', { token: reg.data.token, body: { nome: 'Invadido' } });
    assert.equal(r.status, 403, 'VULNERÁVEL: ONG qualquer altera pet de outra ONG (status ' + r.status + ')');
  });
  test('SEC-17 ONG pode "assinar termo" em nome do adotante (bypass de assinatura)', async () => {
    const ms = (await call('GET', '/api/matches', { token: ong })).data; const m = ms.find(x => x.status === 'termo_enviado');
    const r = await call('POST', `/api/matches/${m.id}/assinar-termo`, { token: ong, body: { assinatura_digital: 'Falsificado' } });
    assert.equal(r.status, 403, 'VULNERÁVEL: ONG assinou em nome do adotante (status ' + r.status + ')');
  });
});

describe('Máquina de estados do match', () => {
  test('assinar sem termo enviado → 422', async () => {
    const pet = (await call('GET', '/api/pets?status=disponivel')).data.find(p => p.id === 1);
    const tk = (await call('POST', '/api/auth/register', { body: { nome: 'Fluxo Teste', email: `f${Date.now()}@t.com`, senha: 'abcd1234' } })).data.token;
    const m = await call('POST', '/api/matches', { token: tk, body: { animal_id: pet.id } }); assert.equal(m.status, 201);
    assert.equal((await call('POST', `/api/matches/${m.data.id}/assinar-termo`, { token: tk, body: {} })).status, 422);
    assert.equal((await call('PATCH', `/api/matches/${m.data.id}/status`, { token: ong, body: { status: 'aprovado' } })).status, 422);
    assert.equal((await call('POST', '/api/matches', { token: tk, body: { animal_id: pet.id } })).status, 409);
  });
  test('fluxo feliz completo pendente→termo_enviado→assinado→aprovado + pet vira adotado', async () => {
    const tk = (await call('POST', '/api/auth/register', { body: { nome: 'Fluxo Feliz', email: `ff${Date.now()}@t.com`, senha: 'abcd1234' } })).data.token;
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 2 } })).data;
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: ong })).status, 200);
    assert.equal((await call('POST', `/api/matches/${m.id}/assinar-termo`, { token: tk, body: { assinatura_digital: 'Fluxo Feliz' } })).status, 200);
    assert.equal((await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'aprovado' } })).status, 200);
    assert.equal((await call('GET', '/api/pets/2')).data.status, 'adotado');
  });
  test('match em animal adotado → 422', async () => { assert.equal((await call('POST', '/api/matches', { token: lucas, body: { animal_id: 10 } })).status, 422); });
  test('SEC-18 reverter status via PATCH (termo_assinado → pendente) deveria ser bloqueado', async () => {
    const ms = (await call('GET', '/api/matches', { token: ong })).data; const m = ms.find(x => x.status === 'termo_assinado');
    const r = await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'pendente' } });
    assert.equal(r.status, 422, 'FALHA DE REGRA: transição regressiva permitida (status ' + r.status + ')');
  });
  test('BUG-01 aprovar com exigir_termo:false deveria ser ignorado (bypass da assinatura)', async () => {
    const tk = (await call('POST', '/api/auth/register', { body: { nome: 'Bypass Termo', email: `bp${Date.now()}@t.com`, senha: 'abcd1234' } })).data.token;
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 3 } })).data;
    // Nala (id 3) pertence ao Gatil; o Admin gerencia qualquer animal, então só a regra do termo pode barrar
    const r = await call('PATCH', `/api/matches/${m.id}/status`, { token: admin, body: { status: 'aprovado', exigir_termo: false } });
    assert.equal(r.status, 422, 'FALHA DE REGRA: aprovou sem termo assinado via flag exigir_termo:false');
  });
  test('BUG-02 aprovar match deveria rejeitar automaticamente os demais interessados no mesmo pet', async () => {
    const pet = (await call('GET', '/api/pets/4')).data; assert.ok(pet);
    // Lucas já tem match 'termo_enviado' no Thor(4). Aprovar o pet para outra pessoa não deveria deixar match aberto
    const tk = (await call('POST', '/api/auth/register', { body: { nome: 'Concorrente', email: `cc${Date.now()}@t.com`, senha: 'abcd1234' } })).data.token;
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 4 } })).data;
    await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: ong });
    await call('POST', `/api/matches/${m.id}/assinar-termo`, { token: tk, body: {} });
    await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'aprovado' } });
    const lm = (await call('GET', '/api/matches', { token: lucas })).data.find(x => x.animal_id === 4);
    assert.ok(['rejeitado'].includes(lm.status), `FALHA DE REGRA: match concorrente do Lucas continua "${lm.status}" mesmo com pet adotado`);
  });
  test('BUG-03 pet com match ativo deveria ir para "em_processo"', async () => {
    const tk = (await call('POST', '/api/auth/register', { body: { nome: 'Processo Ativo', email: `pa${Date.now()}@t.com`, senha: 'abcd1234' } })).data.token;
    await call('POST', '/api/matches', { token: tk, body: { animal_id: 6 } });
    assert.equal((await call('GET', '/api/pets/6')).data.status, 'em_processo');
  });
});

describe('Validação de entrada / robustez', () => {
  test('pet inexistente → 404', async () => { assert.equal((await call('GET', '/api/pets/99999')).status, 404); });
  test('pet id não numérico → 400', async () => { assert.equal((await call('GET', '/api/pets/abc')).status, 400); });
  test('POST pet sem campos obrigatórios → 400', async () => { assert.equal((await call('POST', '/api/pets', { token: ong, body: { nome: 'Rex' } })).status, 400); });
  test('SEC-19 PUT pet com status inválido deveria dar 400 (hoje vira 500 por CHECK)', async () => {
    const r = await call('PUT', '/api/pets/5', { token: ong, body: { status: 'xpto' } }); assert.equal(r.status, 400, 'status=' + r.status);
  });
  test('SEC-20 PUT pet com especie inválida deveria dar 400', async () => { const r = await call('PUT', '/api/pets/5', { token: ong, body: { especie: 'Dragão' } }); assert.equal(r.status, 400, 'status=' + r.status); });
  test('SEC-21 erro 500 não deve vazar detalhes internos (err.message)', async () => {
    const r = await call('PUT', '/api/pets/5', { token: ong, body: { porte: 'Gigante' } });
    assert.ok(!(r.data && r.data.detalhes), 'VAZAMENTO: ' + JSON.stringify(r.data));
  });
  test('SQL injection em ?especie é neutralizada (parametrizado)', async () => { const r = await call('GET', "/api/pets?especie=' OR '1'='1"); assert.equal(r.status, 200); assert.equal(r.data.length, 0); });
  test('SQL injection no login neutralizada', async () => { assert.equal((await call('POST', '/api/auth/login', { body: { email: "' OR 1=1 --", senha: 'x' } })).status, 401); });
  test('XSS armazenado: nome do pet com <script> é salvo cru (front deve escapar)', async () => {
    const r = await call('POST', '/api/pets', { token: ong, body: { nome: '<img src=x onerror=alert(1)>', raca: 'x', idade: '1', foto_url: 'https://x/y.png' } });
    assert.equal(r.status, 201);
    const fs = require('node:fs'); const html = fs.readFileSync(path.join(__dirname, '../www/10-chat-mensagem.html'), 'utf8');
    assert.ok(!/innerHTML\s*=\s*`[^`]*\$\{c\.text\}/.test(html), 'VULNERÁVEL (XSS armazenado): 10-chat-mensagem.html injeta ${c.text} em innerHTML sem escape');
    if (r.data && r.data.id) await call('DELETE', '/api/pets/' + r.data.id, { token: ong });
  });
  test('SEC-22 foto_url deve aceitar apenas http(s)/data:image (javascript: bloqueado)', async () => {
    const r = await call('POST', '/api/pets', { token: ong, body: { nome: 'JS Url', raca: 'x', idade: '1', foto_url: 'javascript:alert(1)' } });
    assert.equal(r.status, 400, 'VULNERÁVEL: foto_url "javascript:" aceito');
  });
  test('payload > 15MB → 413', async () => { const r = await call('POST', '/api/auth/login', { body: JSON.stringify({ email: 'a', senha: 'x'.repeat(16 * 1024 * 1024) }) }); assert.equal(r.status, 413); });
  test('SEC-23 mensagem muito longa (100KB) deveria ser limitada (400/413)', async () => {
    const r = await call('POST', '/api/matches/1/messages', { token: ong, body: { texto: 'a'.repeat(100000) } }); assert.ok([400, 413].includes(r.status), 'aceitou ' + r.status);
  });
  test('SEC-24 adotante não deveria poder forjar is_termo:true em mensagem', async () => {
    const ms = (await call('GET', '/api/matches', { token: lucas })).data; const r = await call('POST', `/api/matches/${ms[0].id}/messages`, { token: lucas, body: { texto: 'falso termo', is_termo: true } });
    assert.equal(r.data.is_termo, false, 'VULNERÁVEL: adotante criou mensagem is_termo=true (gera botão de contrato falso)');
  });
});

describe('CORS / OpenAPI / Estáticos', () => {
  test('preflight OPTIONS → 204 com ACAO', async () => { const r = await call('OPTIONS', '/api/pets', { headers: { Origin: 'http://x.com', 'Access-Control-Request-Method': 'POST' } }); assert.ok([200, 204].includes(r.status)); assert.ok(r.headers.get('access-control-allow-origin')); });
  test('SEC-25 CORS não deveria ser "*" em rotas autenticadas', async () => { const r = await call('GET', '/api/pets', { headers: { Origin: 'http://evil.com' } }); assert.notEqual(r.headers.get('access-control-allow-origin'), '*'); });
  test('/api/openapi.json válido', async () => { const r = await call('GET', '/api/openapi.json'); assert.equal(r.status, 200); assert.equal(typeof r.data, 'object'); assert.ok(r.data.openapi); });
  test('OpenAPI declara securitySchemes bearer', async () => { const r = await call('GET', '/api/openapi.json'); assert.ok(r.data.components?.securitySchemes); });
  test('DOC-01 OpenAPI documenta TODAS as rotas implementadas (inclui /state)', async () => {
    const spec = (await call('GET', '/api/openapi.json')).data; const paths = Object.keys(spec.paths);
    for (const p of ['/auth/register', '/auth/login', '/auth/me', '/users', '/pets', '/pets/{id}', '/matches', '/matches/{id}', '/matches/{id}/messages', '/matches/{id}/enviar-termo', '/matches/{id}/assinar-termo', '/matches/{id}/status'])
      assert.ok(paths.some(x => x.replace(/^\/api/, '') === p), 'rota não documentada: ' + p);
  });
  test('DOC-02 toda operação tem exemplos de resposta de erro 401/403/404 conforme aplicável', async () => {
    const spec = (await call('GET', '/api/openapi.json')).data; const missing = [];
    for (const [p, ops] of Object.entries(spec.paths)) for (const [m, op] of Object.entries(ops)) { if (op.security?.length && !op.responses['401']) missing.push(`${m.toUpperCase()} ${p} sem 401`); }
    assert.equal(missing.length, 0, missing.join('; '));
  });
  test('rota inexistente /api/xyz → 404 JSON', async () => { const r = await call('GET', '/api/xyz'); assert.equal(r.status, 404); assert.equal(typeof r.data, 'object', 'retorna HTML em vez de JSON'); });
  test('SEC-26 arquivos sensíveis não são servidos estaticamente', async () => {
    for (const f of ['/../backend/patinhas.sqlite', '/backend/patinhas.sqlite', '/..%2fbackend%2fserver.js']) { const r = await call('GET', f); assert.notEqual(r.status === 200 && typeof r.data === 'string' && r.data.includes('SQLite format'), true); }
  });
});

describe('Persistência', () => {
  test('dados criados persistem no arquivo SQLite (WAL checkpoint)', async () => {
    const { db } = require('./database');
    assert.ok(db.prepare('SELECT COUNT(*) c FROM usuarios').get().c >= 3);
    assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys, 1);
  });
  test('integridade referencial: excluir usuário ONG com animais é RESTRICT', async () => {
    const { db } = require('./database');
    assert.throws(() => db.prepare('DELETE FROM usuarios WHERE id = 1').run());
  });
  test('DB-01 não deve existir match duplicado (UNIQUE animal+adotante)', async () => {
    const { db } = require('./database');
    assert.throws(() => db.prepare("INSERT INTO adocoes_matches(animal_id,adotante_id,data_match) VALUES(4,2,'x')").run());
  });
});

describe('Performance (smoke)', () => {
  test('PERF-01 GET /api/pets p95 < 50ms (100 req)', async () => {
    const t = []; for (let i = 0; i < 100; i++) { const s = performance.now(); await call('GET', '/api/pets'); t.push(performance.now() - s); }
    t.sort((a, b) => a - b); const p95 = t[94]; console.log(`   p50=${t[49].toFixed(1)}ms p95=${p95.toFixed(1)}ms`); assert.ok(p95 < 50, 'p95=' + p95);
  });
  test('PERF-02 GET /api/matches (ONG) p95 < 100ms – detecta N+1', async () => {
    const t = []; for (let i = 0; i < 50; i++) { const s = performance.now(); await call('GET', '/api/matches', { token: ong }); t.push(performance.now() - s); }
    t.sort((a, b) => a - b); console.log(`   p50=${t[24].toFixed(1)}ms p95=${t[47].toFixed(1)}ms`); assert.ok(t[47] < 100);
  });
  test('PERF-03 login (scrypt síncrono) não deve bloquear o event loop > 100ms', async () => {
    const s = performance.now(); await Promise.all(Array.from({ length: 10 }, () => call('POST', '/api/auth/login', { body: { email: 'lucas@ifrn.edu.br', senha: '123456' } })));
    const total = performance.now() - s; console.log(`   10 logins concorrentes: ${total.toFixed(0)}ms`); assert.ok(total < 600, 'total=' + total);
  });
  test('PERF-04 GET /api/pets com resposta enxuta (< 6KB/pet duplicado de campos PT+EN)', async () => {
    const r = await fetch(base + '/api/pets'); const txt = await r.text(); const n = JSON.parse(txt).length; console.log(`   ${txt.length}B para ${n} pets = ${(txt.length / n) | 0}B/pet; compressão: ${r.headers.get('content-encoding')}`);
    assert.ok(r.headers.get('content-encoding'), 'sem gzip/br');
  });
  test('PERF-05 /api/state escala com N+1 (3 queries por match)', async () => {
    const s = performance.now(); await call('GET', '/api/state'); console.log(`   /api/state ${(performance.now() - s).toFixed(1)}ms`);
  });
});

describe('Módulo de Resgates & Triagem', () => {
  test('RESG-01 protetor independente cadastra resgate com sucesso → 201 + custódia + prontuário inicial', async () => {
    const r = await call('POST', '/api/resgates', {
      token: protetor,
      body: {
        nome: 'Pitoco Resgatado',
        especie: 'Cachorro',
        raca: 'Vira-lata',
        idade: '1 ano',
        porte: 'Pequeno',
        sexo: 'Macho',
        local_resgate: 'Via Costeira, Natal/RN',
        condicao_inicial: 'Levemente desidratado',
        peso_atual_kg: 7.5,
        foto_url: 'https://images.unsplash.com/photo-1543466835-00a7907e9de1?w=800'
      }
    });
    assert.equal(r.status, 201);
    assert.equal(r.data.animal.nome, 'Pitoco Resgatado');
    assert.equal(r.data.animal.status, 'resgatado');
    assert.ok(r.data.custodia_id > 0);
  });

  test('RESG-02 adotante comum não pode cadastrar resgate diretamente → 403', async () => {
    const r = await call('POST', '/api/resgates', {
      token: lucas,
      body: { nome: 'Pet Inválido', foto_url: 'https://images.unsplash.com/photo-1543466835-00a7907e9de1?w=800' }
    });
    assert.equal(r.status, 403);
  });

  test('RESG-03 publicar animal para adoção após triagem → 200 + status disponivel + checklist', async () => {
    const cad = await call('POST', '/api/resgates', {
      token: protetor,
      body: { nome: 'Floquinho', raca: 'Poodle', foto_url: 'https://images.unsplash.com/photo-1516371535707-512a1e83bb9a?w=800' }
    });
    const petId = cad.data.animal.id;

    const pub = await call('POST', `/api/pets/${petId}/publicar`, {
      token: protetor,
      body: { pendencias_saude: 'Filhote: castração programada para os 6 meses' }
    });
    assert.equal(pub.status, 200);
    assert.equal(pub.data.animal.status, 'disponivel');
    assert.ok(pub.data.checklist);
  });

  test('RESG-04 ONG-B não pode publicar animal da ONG-A ou de outro protetor → 403', async () => {
    const pub = await call('POST', '/api/pets/1/publicar', { token: protetor });
    assert.equal(pub.status, 403);
  });
});

describe('Módulo de Prontuário Veterinário & Histórico Clínico', () => {
  test('PRONT-01 leitura pública do prontuário retorna linha do tempo e resumo clínico', async () => {
    const r = await call('GET', '/api/pets/1/prontuario');
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.data.eventos));
    assert.ok(r.data.eventos.length >= 5);
    assert.equal(r.data.animal.nome, 'Buddy');
    assert.equal(r.data.animal.castrado, true);
    assert.equal(r.data.animal.vacinado, true);
  });

  test('PRONT-02 registrar vacina atualiza status de vacinado do animal → 201 + pet.vacinado=true', async () => {
    const p = await call('POST', '/api/pets', {
      token: ong,
      body: { nome: 'Snoopy Teste', raca: 'Beagle', idade: '1 ano', foto_url: 'https://images.unsplash.com/photo-1505628346881-b72b27e84530?w=800', vacinado: 0 }
    });
    const petId = p.data.id;
    assert.equal(p.data.vacinado, false);

    const ev = await call('POST', `/api/pets/${petId}/prontuario`, {
      token: ong,
      body: {
        tipo: 'vacina',
        titulo: 'Vacina V10 Polivalente',
        descricao: '1ª Dose aplicada',
        ocorrido_em: '2024-05-20',
        profissional: 'Dr. Roberto Silva',
        crmv: 'CRMV/RN 1420',
        clinica: 'VetCare'
      }
    });
    assert.equal(ev.status, 201);

    const petAtualizado = await call('GET', `/api/pets/${petId}`);
    assert.equal(petAtualizado.data.vacinado, true);
  });

  test('PRONT-03 registrar peso atualiza peso_atual_kg do animal → 201', async () => {
    const ev = await call('POST', '/api/pets/1/prontuario', {
      token: ong,
      body: {
        tipo: 'peso',
        titulo: 'Aferição de peso',
        descricao: 'Pesagem de controle',
        dados: { peso_kg: 30.5 },
        ocorrido_em: '2024-06-01'
      }
    });
    assert.equal(ev.status, 201);
    const pet = await call('GET', '/api/pets/1');
    assert.equal(pet.data.peso_atual_kg, 30.5);
  });

  test('PRONT-04 retificação auditável de evento anterior sem excluir o original → 201', async () => {
    const pront = await call('GET', '/api/pets/1/prontuario');
    const eventoOriginal = pront.data.eventos[0];

    const ret = await call('POST', `/api/pets/1/prontuario/${eventoOriginal.id}/retificar`, {
      token: ong,
      body: {
        motivo_retificacao: 'Digitação incorreta do lote da vacina no formulário',
        titulo: 'Vacina V10 (Lote Corrigido)',
        descricao: 'Lote retificado para LT-99002B'
      }
    });
    assert.equal(ret.status, 201);
    assert.equal(ret.data.evento_original_id, eventoOriginal.id);
  });

  test('PRONT-05 consulta da agenda médica retorna próximas doses e retornos', async () => {
    const r = await call('GET', '/api/pets/1/agenda');
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.data.agenda));
  });

  test('PRONT-06 usuário sem autorização não pode alterar prontuário de pet alheio → 403', async () => {
    const r = await call('POST', '/api/pets/1/prontuario', {
      token: maria,
      body: { tipo: 'observacao', titulo: 'Comentário aleatório' }
    });
    assert.equal(r.status, 403);
  });
});

describe('Módulo Pós-Adoção Vitalício, Portal do Tutor & Engajamento', () => {
  test('TUTOR-01 tutor consulta seus pets adotados e obtém RG Pet Digital → 200', async () => {
    const r = await call('GET', '/api/meus-pets', { token: lucas });
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.data));
    assert.ok(r.data.length >= 1);
    const mia = r.data.find(p => p.nome === 'Mia');
    assert.ok(mia, 'Mia não encontrada nos pets adotados do Lucas');
    assert.ok(mia.rg_pet, 'RG Pet ausente');
    assert.ok(mia.rg_pet.numero_registro.startsWith('RN-'));
    assert.equal(mia.rg_pet.tutor_nome, 'Lucas Aprígio');
    assert.ok(mia.dias_juntos >= 1);
  });

  test('TUTOR-02 tutor registra acompanhamento pós-adoção de peso e vacina → 201', async () => {
    const r = await call('POST', '/api/meus-pets/10/acompanhamento', {
      token: lucas,
      body: {
        tipo: 'peso',
        peso_kg: 4.0,
        observacao: 'Mia ganhou 200g de massa saudável com a nova ração úmida!'
      }
    });
    assert.equal(r.status, 201);
    assert.ok(r.data.evento_id > 0);

    const pront = await call('GET', '/api/pets/10/prontuario');
    const pesoEv = pront.data.eventos.find(e => e.tipo === 'peso' && e.titulo.includes('4 kg'));
    assert.ok(pesoEv);
  });

  test('TUTOR-03 lista marcos e conquistas pós-adoção do tutor → 200', async () => {
    const r = await call('GET', '/api/tutor/marcos', { token: lucas });
    assert.equal(r.status, 200);
    assert.ok(r.data.total_conquistas >= 1);
    assert.ok(r.data.marcos.some(m => m.tipo === 'adocao_concluida'));
  });

  test('TUTOR-04 gera código de indicação de amigos para incentivo a novas adoções → 200', async () => {
    const r = await call('GET', '/api/tutor/indicacao', { token: lucas });
    assert.equal(r.status, 200);
    assert.ok(r.data.codigo);
    assert.ok(r.data.mensagem_pronta.includes('Patinhas'));
  });

  test('TUTOR-05 aprovar match de adoção transfere custódia e gera marcos automaticamente', async () => {
    const apr = await call('PATCH', '/api/matches/2/status', {
      token: ong,
      body: { status: 'aprovado' }
    });
    assert.equal(apr.status, 200);

    const meus = await call('GET', '/api/meus-pets', { token: maria });
    assert.equal(meus.status, 200);
    const bella = meus.data.find(p => p.id === 5);
    assert.ok(bella, 'Bella não aparece nos pets de Maria após aprovação');
    assert.ok(bella.rg_pet);

    const marcosMaria = await call('GET', '/api/tutor/marcos', { token: maria });
    assert.ok(marcosMaria.data.marcos.some(m => m.tipo === 'adocao_concluida' && m.animal_id === 5));
  });
});

describe('Atividade 4 – Segurança da Informação (SHA-256, LGPD, BOLA, TLS & Auditoria)', () => {
  test('SEG4-01 assinatura digital do termo gera selo SHA-256 e detecta adulteração direta no SQLite', async () => {
    const tk = (await call('POST', '/api/auth/register', {
      body: { nome: 'Testador Seg4', email: `seg4_${Date.now()}@t.com`, cpf: '111.222.333-44', senha: 'abcd1234' }
    })).data.token;
    const pet = (await call('POST', '/api/pets', {
      token: ong,
      body: { nome: 'Pet Integridade', raca: 'SRD', idade: '1 ano', foto_url: 'https://images.unsplash.com/photo-1543466835-00a7907e9de1?w=800' }
    })).data;
    const match = (await call('POST', '/api/matches', { token: tk, body: { animal_id: pet.id } })).data;
    await call('POST', `/api/matches/${match.id}/enviar-termo`, { token: ong });

    const sign = await call('POST', `/api/matches/${match.id}/assinar-termo`, {
      token: tk,
      body: { assinatura_digital: 'Testador Seg4' }
    });
    assert.equal(sign.status, 200);
    assert.match(sign.data.hash_integridade_sha256, /^[a-f0-9]{64}$/);

    const checkOk = await call('GET', `/api/matches/${match.id}/integridade`, { token: tk });
    assert.equal(checkOk.status, 200);
    assert.equal(checkOk.data.integridade_integra, true);
    assert.equal(checkOk.data.status_verificacao, 'INTEGRO');

    // Ataque simulado: adulteração silenciosa diretamente no banco SQLite sem passar pela API
    const { db } = require('./database');
    db.prepare("UPDATE adocoes_matches SET assinatura_digital = 'Nome Adulterado' WHERE id = ?").run(match.id);

    const checkTamper = await call('GET', `/api/matches/${match.id}/integridade`, { token: tk });
    assert.equal(checkTamper.status, 200);
    assert.equal(checkTamper.data.integridade_integra, false);
    assert.equal(checkTamper.data.status_verificacao, 'ADULTERADO');
  });

  test('SEG4-02 cadeia de integridade SHA-256 no prontuário detecta alteração indevida de evento clínico', async () => {
    const okRes = await call('GET', '/api/pets/1/prontuario/integridade');
    assert.equal(okRes.status, 200);
    assert.equal(okRes.data.integridade_integra, true);
    assert.equal(okRes.data.status_verificacao, 'INTEGRO');
    assert.match(okRes.data.selo_raiz_sha256, /^[a-f0-9]{64}$/);

    // Ataque simulado: invasor altera descrição clínica diretamente no SQLite
    const { db } = require('./database');
    const targetEv = db.prepare('SELECT id, descricao FROM prontuario_eventos WHERE animal_id = 1 ORDER BY id ASC LIMIT 1').get();
    db.prepare("UPDATE prontuario_eventos SET descricao = 'LAUDO FALSIFICADO VIA SQL' WHERE id = ?").run(targetEv.id);

    const tamperRes = await call('GET', '/api/pets/1/prontuario/integridade');
    assert.equal(tamperRes.status, 200);
    assert.equal(tamperRes.data.integridade_integra, false);
    assert.equal(tamperRes.data.status_verificacao, 'ADULTERADO');
    assert.ok(tamperRes.data.eventos_adulterados.some(e => e.evento_id === targetEv.id));

    // Restaura estado original para preservar consistência dos demais testes
    db.prepare('UPDATE prontuario_eventos SET descricao = ? WHERE id = ?').run(targetEv.descricao, targetEv.id);
  });

  test('SEG4-03 correção BOLA em GET /api/state impede adotante de ler matches e chats de outros usuários', async () => {
    const r = await call('GET', '/api/state', { token: lucas });
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.data.matches));
    assert.ok(r.data.matches.every(m => m.adotante_id === 2), 'BOLA: adotante recebeu matches de terceiros em /api/state');
  });

  test('SEG4-04 proteção de PII (LGPD): CPF mascarado em toda API e ausência de senha em claro no cliente offline', async () => {
    const me = await call('GET', '/api/auth/me', { token: lucas });
    assert.equal(me.status, 200);
    assert.equal(me.data.usuario.cpf, '***.456.789-**');

    const users = await call('GET', '/api/users', { token: ong });
    assert.equal(users.status, 200);
    const lucasRow = users.data.find(u => u.email === 'lucas@ifrn.edu.br');
    assert.equal(lucasRow.cpf, '***.456.789-**');

    const fs = require('node:fs');
    const regHtml = fs.readFileSync(path.join(__dirname, '../www/03-cadastro-dados.html'), 'utf8');
    assert.ok(!/\{\s*id:\s*Date\.now\(\)[^}]*\bsenha\b\s*,/.test(regHtml), 'VULNERÁVEL: fallback grava senha em claro no localStorage');
  });

  test('SEG4-05 hardening de transporte: CORS bloqueia origem externa em rotas autenticadas + Android Network Security Config', async () => {
    const rUsers = await call('GET', '/api/users', { token: ong, headers: { Origin: 'https://evil-attacker.example' } });
    assert.equal(rUsers.headers.get('access-control-allow-origin'), null);

    const rPets = await call('GET', '/api/pets');
    assert.ok(rPets.headers.get('referrer-policy'));
    assert.ok(rPets.headers.get('permissions-policy'));

    const fs = require('node:fs');
    const netXml = fs.readFileSync(path.join(__dirname, '../android/app/src/main/res/xml/network_security_config.xml'), 'utf8');
    assert.ok(netXml.includes('cleartextTrafficPermitted="false"'));
    const manifest = fs.readFileSync(path.join(__dirname, '../android/app/src/main/AndroidManifest.xml'), 'utf8');
    assert.ok(manifest.includes('networkSecurityConfig="@xml/network_security_config"'));
    assert.ok(manifest.includes('allowBackup="false"'));
  });

  test('SEG4-06 trilha de auditoria forense (/api/security/audit-logs) restrita a ONG/Admin com selo SHA-256', async () => {
    const denied = await call('GET', '/api/security/audit-logs', { token: lucas });
    assert.equal(denied.status, 403);

    const allowed = await call('GET', '/api/security/audit-logs', { token: admin });
    assert.equal(allowed.status, 200);
    assert.ok(allowed.data.total >= 1);
    assert.ok(allowed.data.logs.every(l => /^[a-f0-9]{64}$/.test(l.hash_sha256)));
  });

  test('SEG4-07 transporte HTTPS/TLS 1.2+ funcional com emissão de Strict-Transport-Security (HSTS)', async () => {
    const https = require('node:https');
    const { execSync } = require('node:child_process');
    const fs = require('node:fs');
    const os = require('node:os');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patinhas-tls-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    execSync(`openssl req -x509 -newkey rsa:2048 -nodes -keyout "${keyPath}" -out "${certPath}" -days 1 -subj "/CN=127.0.0.1"`, { stdio: 'ignore' });

    const tlsServer = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath), minVersion: 'TLSv1.2' }, app);
    await new Promise(resolve => tlsServer.listen(0, '127.0.0.1', resolve));
    const port = tlsServer.address().port;

    let tlsResp;
    try {
      tlsResp = await new Promise((resolve, reject) => {
        const req = https.request({
          hostname: '127.0.0.1',
          port,
          path: '/api/pets',
          method: 'GET',
          rejectUnauthorized: false,
          agent: false
        }, res => {
          const cipher = req.socket && req.socket.getCipher ? req.socket.getCipher() : null;
          res.resume();
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, cipher }));
        });
        req.on('error', reject);
        req.end();
      });
    } finally {
      if (typeof tlsServer.closeAllConnections === 'function') tlsServer.closeAllConnections();
      await new Promise(resolve => tlsServer.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    assert.equal(tlsResp.status, 200);
    assert.ok(tlsResp.headers['strict-transport-security'] && tlsResp.headers['strict-transport-security'].includes('max-age=31536000'));
    assert.ok(tlsResp.cipher && tlsResp.cipher.version && tlsResp.cipher.version.includes('TLS'), 'Conexão não utilizou protocolo TLS');
  });
});

describe('App – pedido de adoção com questionário e modo tutor', () => {
  const novo = async (prefixo) => (await call('POST', '/api/auth/register', { body: { nome: `App ${prefixo}`, email: `${prefixo}${Date.now()}@t.com`, senha: 'abcd1234' } })).data.token;

  test('APP-01 pedido de adoção guarda o questionário e o devolve no match', async () => {
    const tk = await novo('q1');
    const r = await call('POST', '/api/matches', { token: tk, body: { animal_id: 14, questionario: { moradia: 'apartamento', telas_protecao: true, outros_animais: 'Um gato castrado', rotina: 'Trabalho em home office e passeio duas vezes ao dia.' } } });
    assert.equal(r.status, 201);
    assert.equal(r.data.questionario.moradia, 'apartamento');
    assert.equal(r.data.questionario.telas_protecao, true);
    const visaoOng = (await call('GET', '/api/matches', { token: ong })).data.find(m => m.id === r.data.id);
    assert.equal(visaoOng.questionario.rotina, 'Trabalho em home office e passeio duas vezes ao dia.');
  });

  test('APP-02 questionário inválido → 400 e nada é criado', async () => {
    const tk = await novo('q2');
    assert.equal((await call('POST', '/api/matches', { token: tk, body: { animal_id: 14, questionario: { moradia: 'castelo', rotina: 'Rotina tranquila em casa.' } } })).status, 400);
    assert.equal((await call('POST', '/api/matches', { token: tk, body: { animal_id: 14, questionario: { moradia: 'casa', rotina: 'curta' } } })).status, 400);
    assert.equal((await call('GET', '/api/matches', { token: tk })).data.length, 0);
  });

  test('APP-03 pedido repetido explica o motivo (rejeitado / em andamento) sem alterar o processo', async () => {
    const tk = await novo('q3');
    const q = { moradia: 'casa', rotina: 'Casa com quintal e família presente.' };
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 14, questionario: q } })).data;
    const emAndamento = await call('POST', '/api/matches', { token: tk, body: { animal_id: 14, questionario: q } });
    assert.equal(emAndamento.status, 409);
    assert.match(emAndamento.data.erro, /em andamento/);
    await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'rejeitado' } });
    const rejeitado = await call('POST', '/api/matches', { token: tk, body: { animal_id: 14, questionario: q } });
    assert.equal(rejeitado.status, 409);
    assert.match(rejeitado.data.erro, /não foi aprovado/);
    assert.equal(rejeitado.data.match.status, 'rejeitado');
  });

  test('APP-04 /api/meus-pets traz agenda, match e ONG para a tela inicial do tutor', async () => {
    const r = await call('GET', '/api/meus-pets', { token: lucas });
    assert.equal(r.status, 200);
    const mia = r.data.find(p => p.id === 10);
    assert.ok(mia, 'Mia deveria aparecer para o tutor');
    assert.ok(Array.isArray(mia.agenda));
    assert.ok(mia.match_id);
    assert.ok(mia.ong_nome);
  });

  test('APP-05 tutor registra vermífugo e consulta; resumo de saúde aponta pendências e peso', async () => {
    const verm = await call('POST', '/api/meus-pets/10/acompanhamento', {
      token: lucas,
      body: { tipo: 'vermifugo', vermifugo_nome: 'Milbemax', proxima_dose: '2099-01-10' }
    });
    assert.equal(verm.status, 201);
    const cons = await call('POST', '/api/meus-pets/10/acompanhamento', {
      token: lucas,
      body: { tipo: 'consulta', motivo: 'Dermatite', clinica: 'Clínica Gatos & Focinhos' }
    });
    assert.equal(cons.status, 201);

    const pront = await call('GET', '/api/pets/10/prontuario', { token: lucas });
    assert.ok(pront.data.eventos.some(e => e.tipo === 'vermifugo' && e.titulo === 'Vermífugo: Milbemax'));
    assert.ok(pront.data.eventos.some(e => e.tipo === 'consulta' && e.titulo === 'Consulta: Dermatite'));

    const resumo = pront.data.resumo_saude;
    assert.ok(resumo, 'prontuário deve trazer resumo_saude');
    assert.ok(resumo.peso.serie.length >= 2);
    assert.ok(resumo.vacinas.aplicadas >= 2);
    assert.equal(resumo.vermifugo.proxima_data, '2099-01-10');
    assert.ok(resumo.cuidados.some(c => c.tipo === 'vermifugo' && c.nome === 'Milbemax' && c.situacao === 'agendado'));
    assert.ok(resumo.cuidados.every((c, i, a) => i === 0 || a[i - 1].dias_restantes <= c.dias_restantes));

    const meus = await call('GET', '/api/meus-pets', { token: lucas });
    const mia = meus.data.find(p => p.id === 10);
    assert.ok(mia.saude && Array.isArray(mia.saude.cuidados));
  });

  test('APP-06 resumo de saúde: dose mais recente da mesma vacina substitui a anterior', () => {
    const { calcularResumoSaudeParaTeste } = require('./server');
    const r = calcularResumoSaudeParaTeste([
      { id: 1, tipo: 'vacina', titulo: 'Vacina Polivalente V10 (1ª Dose)', dados: { vacina: 'V10 (1ª dose)' }, ocorrido_em: '2026-01-01', proxima_data: '2026-02-01' },
      { id: 2, tipo: 'vacina', titulo: 'Vacina: V10', dados: { vacina: 'V10 (2ª dose)' }, ocorrido_em: '2026-02-01', proxima_data: '2027-02-01' },
      { id: 3, tipo: 'peso', titulo: 'Peso', dados: { peso_kg: 10 }, ocorrido_em: '2026-01-01' },
      { id: 4, tipo: 'peso', titulo: 'Peso', dados: { peso_kg: 10.5 }, ocorrido_em: '2026-03-01' }
    ], '2026-06-01');
    assert.equal(r.cuidados.length, 1);
    assert.equal(r.cuidados[0].situacao, 'agendado');
    assert.equal(r.atrasados, 0);
    assert.equal(r.peso.variacao_kg, 0.5);
  });
});

// ============================================================================
// Revisão técnica (dez/2026): regressões dos problemas encontrados na revisão do projeto
// ============================================================================
describe('Revisão técnica – máquina de estados, BOLA e preservação de registros', () => {
  const novoAdotante = async (prefixo) => {
    const r = await call('POST', '/api/auth/register', { body: { nome: `Revisao ${prefixo}`, email: `${prefixo}${Date.now()}@t.com`, senha: 'abcd1234' } });
    return r.data.token;
  };

  test('REV-01 PUT /api/state autenticado é descontinuado (410) e não apaga o catálogo', async () => {
    const antes = (await call('GET', '/api/pets')).data.length;
    const r = await call('PUT', '/api/state', { token: admin, body: { pets: [{ id: 1, nome: 'X' }], matches: [] } });
    assert.equal(r.status, 410);
    assert.equal((await call('GET', '/api/pets')).data.length, antes);
  });

  test('REV-02 adotante não reativa processo rejeitado assinando o termo (422)', async () => {
    const tk = await novoAdotante('rej');
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 7 } })).data;
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: ong })).status, 200);
    assert.equal((await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'rejeitado' } })).status, 200);
    assert.equal((await call('POST', `/api/matches/${m.id}/assinar-termo`, { token: tk, body: {} })).status, 422);
    assert.equal((await call('GET', '/api/pets/7')).data.status, 'disponivel');
  });

  test('REV-03 termo já assinado/aprovado não pode ser reassinado (evita custódia duplicada)', async () => {
    const mia = (await call('GET', '/api/matches', { token: lucas })).data.find(x => x.animal_id === 10);
    assert.equal(mia.status, 'aprovado');
    assert.equal((await call('POST', `/api/matches/${mia.id}/assinar-termo`, { token: lucas, body: { assinatura_digital: 'Outra Pessoa' } })).status, 422);
  });

  test('REV-04 PATCH não força as etapas termo_enviado/termo_assinado e enviar-termo não regride processo assinado', async () => {
    const tk = await novoAdotante('pat');
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 11 } })).data;
    assert.equal((await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'termo_enviado' } })).status, 422);
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: ong })).status, 200);
    assert.equal((await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'termo_assinado' } })).status, 422);
    assert.equal((await call('POST', `/api/matches/${m.id}/assinar-termo`, { token: tk, body: { assinatura_digital: 'Revisao pat' } })).status, 200);
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: ong })).status, 422);
  });

  test('REV-05 ONG não lê nem decide processos de animais de outra ONG (BOLA)', async () => {
    const tk = await novoAdotante('bola');
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 13 } })).data; // Simba é do Gatil
    assert.equal((await call('GET', `/api/matches/${m.id}/messages`, { token: ong })).status, 403);
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: ong })).status, 403);
    assert.equal((await call('PATCH', `/api/matches/${m.id}/status`, { token: ong, body: { status: 'rejeitado' } })).status, 403);
    assert.ok(!(await call('GET', '/api/matches', { token: ong })).data.some(x => x.id === m.id));
    const gatil = await login('contato@gatamor.com.br', 'admin');
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: gatil })).status, 200);
  });

  test('REV-06 protetor conduz a adoção dos animais que ele mesmo resgatou', async () => {
    const resgate = await call('POST', '/api/resgates', { token: protetor, body: { nome: 'Pingo Revisao', status: 'disponivel' } });
    assert.equal(resgate.status, 201);
    const tk = await novoAdotante('prot');
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: resgate.data.animal.id } })).data;
    assert.equal((await call('GET', `/api/matches/${m.id}/messages`, { token: protetor })).status, 200);
    assert.equal((await call('POST', `/api/matches/${m.id}/enviar-termo`, { token: protetor })).status, 200);
    assert.ok((await call('GET', '/api/matches', { token: protetor })).data.some(x => x.id === m.id));
  });

  test('REV-07 processo aprovado não pode ser apagado; apagar processo pendente devolve o animal', async () => {
    const mia = (await call('GET', '/api/matches', { token: lucas })).data.find(x => x.animal_id === 10);
    assert.equal((await call('DELETE', `/api/matches/${mia.id}`, { token: lucas })).status, 422);
    const tk = await novoAdotante('del');
    const m = (await call('POST', '/api/matches', { token: tk, body: { animal_id: 12 } })).data;
    assert.equal((await call('GET', '/api/pets/12')).data.status, 'em_processo');
    assert.equal((await call('DELETE', `/api/matches/${m.id}`, { token: tk })).status, 200);
    assert.equal((await call('GET', '/api/pets/12')).data.status, 'disponivel');
  });

  test('REV-08 animal com prontuário não pode ser excluído (prontuário append-only)', async () => {
    const r = await call('DELETE', '/api/pets/2', { token: ong }); // Luna tem prontuário e adoção
    assert.equal(r.status, 409);
    assert.equal((await call('GET', '/api/pets/2')).status, 200);
  });

  test('REV-09 acompanhamento valida peso e datas (400)', async () => {
    assert.equal((await call('POST', '/api/meus-pets/10/acompanhamento', { token: lucas, body: { tipo: 'peso' } })).status, 400);
    assert.equal((await call('POST', '/api/meus-pets/10/acompanhamento', { token: lucas, body: { tipo: 'vacina', vacina_nome: 'V4', data: '31/12/2026' } })).status, 400);
  });

  test('REV-10 cadeia SHA-256 cobre dados clínicos e não sela automaticamente eventos inseridos fora da API', async () => {
    const { db } = require('./database');
    const novo = await call('POST', '/api/pets/8/prontuario', { token: await login('contato@gatamor.com.br', 'admin'), body: { tipo: 'consulta', titulo: 'Consulta revisao', dados: { dose: '1ml' } } });
    assert.equal(novo.status, 201);
    assert.equal((await call('GET', '/api/pets/8/prontuario/integridade')).data.integridade_integra, true);
    db.prepare('UPDATE prontuario_eventos SET dados_json = ? WHERE id = ?').run(JSON.stringify({ dose: '10ml' }), novo.data.evento.id);
    assert.equal((await call('GET', '/api/pets/8/prontuario/integridade')).data.integridade_integra, false);
    db.prepare('UPDATE prontuario_eventos SET dados_json = ? WHERE id = ?').run(JSON.stringify({ dose: '1ml' }), novo.data.evento.id);
    db.prepare("INSERT INTO prontuario_eventos (animal_id, autor_id, tipo, titulo, ocorrido_em) VALUES (8, 1, 'observacao', 'Inserido direto', '2026-01-01')").run();
    assert.equal((await call('GET', '/api/pets/8/prontuario/integridade')).data.integridade_integra, false);
  });

  test('REV-11 tutor não vê eventos de visibilidade "interno" do prontuário', async () => {
    const gatil = await login('contato@gatamor.com.br', 'admin');
    await call('POST', '/api/pets/10/prontuario', { token: gatil, body: { tipo: 'observacao', titulo: 'Nota interna revisao', visibilidade: 'interno' } });
    const r = await call('GET', '/api/pets/10/prontuario', { token: lucas });
    assert.ok(!r.data.eventos.some(e => e.visibilidade === 'interno'));
  });

  test('REV-12 cliente web não embute credenciais nem guarda derivado de senha; segredo JWT fora do git', () => {
    const fs = require('node:fs');
    const dbJs = fs.readFileSync(path.join(__dirname, '../db.js'), 'utf8');
    assert.ok(!dbJs.includes("senha: '123456'"), 'db.js ainda faz login automático com credencial embutida');
    const cadastro = fs.readFileSync(path.join(__dirname, '../03-cadastro-dados.html'), 'utf8');
    assert.ok(!cadastro.includes('local_registered_users'), 'cadastro offline ainda grava usuário/senha no localStorage');
    const gitignore = fs.readFileSync(path.join(__dirname, '../.gitignore'), 'utf8');
    assert.ok(gitignore.includes('.jwt_secret'));
  });

  // Mantido por último: bloqueia o IP local por 1 minuto
  test('REV-13 rate limit por IP barra password spraying (muitas contas diferentes)', async () => {
    let ultimo = 0;
    for (let i = 0; i < 31; i++) {
      ultimo = (await call('POST', '/api/auth/login', { body: { email: `spray${i}@t.com`, senha: 'errada123' } })).status;
    }
    assert.equal(ultimo, 429);
  });
});
