// ============================================================================
// backend/server.js - Servidor API HTTP/REST (Arquitetura Distribuída - Etapa 3)
// Projeto Integrador: Patinhas (Adoção Responsável de Animais) - IFRN
// ============================================================================
const express = require('express');
const cors = require('cors');
const compression = require('compression');
const path = require('node:path');
const fs = require('node:fs');
const https = require('node:https');
const crypto = require('node:crypto');
const {
  db,
  DB_PATH,
  hashPassword,
  verifyPassword,
  computeTermoSha256,
  computeProntuarioSha256,
  getUltimoHashProntuario,
  PRONTUARIO_HASH_VERSAO_ATUAL,
  maskCpf,
  recordAuditLog
} = require('./database');

const app = express();

// Desativa cabeçalho de tecnologia para prevenir enumeração de fingerprint (CWE-200)
app.disable('x-powered-by');

// Middleware de compressão de respostas HTTP (GZIP/Deflate)
app.use(compression({ threshold: 512 }));

// Cabeçalhos de Segurança HTTP e Proteção de Transporte (OWASP / HSTS / CSP)
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline' https: data:; img-src 'self' https: data: blob:;");
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// Configuração de CORS com Allowlist para Rotas Autenticadas e Sensíveis
const TRUSTED_ORIGINS = [
  /^https?:\/\/(localhost|127\.0\.0\.1|10\.0\.2\.2)(:\d+)?$/,
  /^capacitor:\/\/localhost$/,
  /^ionic:\/\/localhost$/,
  /^https:\/\/lucasaprigio(dev)?\.github\.io$/
];

function isTrustedOrigin(origin) {
  if (!origin) return true;
  return TRUSTED_ORIGINS.some(rx => rx.test(origin));
}

app.use(cors((req, callback) => {
  const origin = req.headers.origin;
  const isPublicCatalog = req.path.startsWith('/api/pets') && ['GET', 'OPTIONS'].includes(req.method) && !req.path.includes('integridade');

  if (isTrustedOrigin(origin)) {
    return callback(null, {
      origin: true,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization']
    });
  }

  // Origem externa não confiável: bloqueia credenciais e CORS em rotas sensíveis/autenticadas
  if (isPublicCatalog && origin) {
    return callback(null, {
      origin: origin,
      credentials: false,
      methods: ['GET', 'OPTIONS'],
      allowedHeaders: ['Content-Type']
    });
  }

  return callback(null, { origin: false });
}));

app.use(express.json({ limit: '15mb' }));

// Chave secreta segura para assinatura de tokens JWT (HMAC-SHA256)
// Armazenada de forma persistente em arquivo local (.jwt_secret) para manter a sessão válida entre reinícios
const JWT_SECRET_FILE = path.join(__dirname, '.jwt_secret');
// Segredos que já foram públicos (o default de exemplo e o .jwt_secret que chegou a ser versionado
// no repositório, identificado só pelo SHA-256) nunca são aceitos: o servidor gera um novo.
const SEGREDOS_JWT_VAZADOS_SHA256 = new Set([
  '8298420e510ff949e9b6601c5797e3584e9cd5d0d2f9d60f7c09fbd33d63a304'
]);
function isSegredoJwtVazado(secret) {
  if (!secret || secret === 'patinhas_ifrn_jwt_secret_key_2026') return true;
  return SEGREDOS_JWT_VAZADOS_SHA256.has(crypto.createHash('sha256').update(String(secret).trim()).digest('hex'));
}
function getOrCreateJwtSecret() {
  if (process.env.JWT_SECRET && !isSegredoJwtVazado(process.env.JWT_SECRET)) {
    return process.env.JWT_SECRET;
  }
  try {
    if (fs.existsSync(JWT_SECRET_FILE)) {
      const saved = fs.readFileSync(JWT_SECRET_FILE, 'utf8').trim();
      if (saved.length >= 32 && !isSegredoJwtVazado(saved)) {
        return saved;
      }
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(JWT_SECRET_FILE, generated, 'utf8');
    return generated;
  } catch (_) {
    return crypto.randomBytes(32).toString('hex');
  }
}
const JWT_SECRET = getOrCreateJwtSecret();

// ============================================================================
// RATE LIMITING EM MEMÓRIA CONTRA BRUTE FORCE (OWASP Authentication Cheat Sheet)
// ============================================================================
const failedLoginAttempts = new Map();
const LOGIN_JANELA_MS = 60000;
const LOGIN_MAX_FALHAS_POR_CONTA = 10; // mesma conta a partir do mesmo IP
const LOGIN_MAX_FALHAS_POR_IP = 30;    // qualquer conta a partir do mesmo IP (password spraying)

function getRateRecord(key, now) {
  const record = failedLoginAttempts.get(key) || { count: 0, resetAt: now + LOGIN_JANELA_MS };
  if (now > record.resetAt) {
    record.count = 0;
    record.resetAt = now + LOGIN_JANELA_MS;
  }
  return record;
}

// Remove periodicamente janelas vencidas para o Map não crescer sem limite
const limpezaRateLimit = setInterval(() => {
  const now = Date.now();
  for (const [key, record] of failedLoginAttempts) {
    if (now > record.resetAt) failedLoginAttempts.delete(key);
  }
}, LOGIN_JANELA_MS);
limpezaRateLimit.unref();

function loginRateLimiter(req, res, next) {
  const ip = req.ip || req.socket.remoteAddress || 'client';
  const email = (req.body && req.body.email) ? String(req.body.email).trim().toLowerCase() : '';
  const key = `${ip}:${email}`;
  const ipKey = `ip:${ip}`;
  const now = Date.now();
  const record = getRateRecord(key, now);
  const ipRecord = getRateRecord(ipKey, now);

  if (record.count >= LOGIN_MAX_FALHAS_POR_CONTA || ipRecord.count >= LOGIN_MAX_FALHAS_POR_IP) {
    recordAuditLog({
      evento: 'RATE_LIMIT_BRUTE_FORCE',
      categoria: 'AUTENTICACAO',
      email_referencia: email,
      ip_origem: ip,
      detalhes: { tentativas: record.count }
    });
    return res.status(429).json({
      erro: 'Muitas tentativas incorretas de autenticação para esta conta. Por segurança, aguarde 1 minuto.',
      codigo: 429
    });
  }

  req._loginRateRecord = record;
  req._loginRateKey = key;
  req._loginIpRecord = ipRecord;
  req._loginIpKey = ipKey;
  next();
}

// ============================================================================
// UTILITÁRIOS DE VALIDAÇÃO E SEGURANÇA
// ============================================================================
function isValidImageUrl(url) {
  if (!url || typeof url !== 'string') return false;
  const trimmed = url.trim();
  return trimmed.startsWith('http://') || trimmed.startsWith('https://') || trimmed.startsWith('data:image/') || trimmed.startsWith('/');
}

// Datas no formato AAAA-MM-DD (válidas no calendário)
function isValidIsoDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === value;
}

// Executa várias escritas como uma unidade atômica (tudo ou nada)
function runInTransaction(fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch (_) {}
    throw err;
  }
}

// Controle de acesso horizontal (BOLA): quem gerencia um animal é a ONG/Protetor que o cadastrou, ou o Admin
function canManagePet(user, pet) {
  return Boolean(user && pet && (user.perfil === 'admin' || pet.ong_id === user.id));
}

// Participantes de um processo de adoção: o adotante titular e o gestor do animal (ou Admin)
function canAccessMatch(user, match, pet) {
  if (!user || !match) return false;
  return match.adotante_id === user.id || canManagePet(user, pet);
}

// Código "Indique um Amigo" com sufixo aleatório criptográfico (evita colisão com o UNIQUE)
function gerarCodigoIndicacao(tutorId) {
  return `PATINHAS-${tutorId}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

// Questionário de pré-adoção: respostas curtas que ajudam a ONG a avaliar o candidato
const MORADIAS_VALIDAS = ['casa', 'casa_com_quintal', 'apartamento', 'outro'];
function validarQuestionario(q) {
  if (q === undefined || q === null) return { ok: true, valor: null };
  if (typeof q !== 'object' || Array.isArray(q)) return { ok: false, erro: 'O campo "questionario" deve ser um objeto.' };
  const texto = (v, max) => (v === undefined || v === null) ? null : String(v).trim().slice(0, max);
  const valor = {
    moradia: q.moradia ? String(q.moradia) : null,
    telas_protecao: q.telas_protecao === undefined ? null : Boolean(q.telas_protecao),
    outros_animais: texto(q.outros_animais, 300),
    rotina: texto(q.rotina, 500),
    experiencia: texto(q.experiencia, 500)
  };
  if (!valor.moradia || !MORADIAS_VALIDAS.includes(valor.moradia)) {
    return { ok: false, erro: `Informe "questionario.moradia": ${MORADIAS_VALIDAS.join(', ')}.` };
  }
  if (!valor.rotina || valor.rotina.length < 10) {
    return { ok: false, erro: 'Conte um pouco da sua rotina em "questionario.rotina" (mínimo 10 caracteres).' };
  }
  return { ok: true, valor };
}

function parseQuestionario(raw) {
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (_) { return null; }
}

function getPetOfMatch(match) {
  return match ? db.prepare('SELECT * FROM animais WHERE id = ?').get(match.animal_id) : null;
}

// ============================================================================
// UTILITÁRIOS DE AUTENTICAÇÃO JWT (RFC 7519)
// ============================================================================
function generateToken(user) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    id: user.id,
    nome: user.nome,
    email: user.email,
    perfil: user.perfil,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + (60 * 60 * 24 * 7) // 7 dias
  })).toString('base64url');

  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');

  return `${header}.${payload}.${signature}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts;

  const expectedSig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');

  if (signature.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig))) return null;

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8'));
    if (decoded.exp && decoded.exp < Math.floor(Date.now() / 1000)) return null;
    return decoded;
  } catch (e) {
    return null;
  }
}

// ============================================================================
// MIDDLEWARES DE AUTENTICAÇÃO E CONTROLE DE ACESSO (RBAC)
// ============================================================================
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

  if (!token) {
    return res.status(401).json({
      erro: 'Não autorizado. Token de autenticação ausente no cabeçalho Authorization: Bearer <token>.',
      codigo: 401
    });
  }

  const decoded = verifyToken(token);
  if (!decoded) {
    return res.status(401).json({
      erro: 'Token JWT inválido ou expirado. Faça login novamente.',
      codigo: 401
    });
  }

  // Confirma se o usuário ainda existe no banco relacional (com mascaramento LGPD de CPF)
  const user = db.prepare('SELECT id, nome, cpf, telefone, email, perfil, avatar_url, criado_em FROM usuarios WHERE id = ?').get(decoded.id);
  if (!user) {
    return res.status(401).json({
      erro: 'Usuário associado ao token não foi encontrado no banco de dados.',
      codigo: 401
    });
  }

  req.user = { ...user, cpf: maskCpf(user.cpf) };
  next();
}

function sanitizeUserDto(u) {
  if (!u) return null;
  return { ...u, cpf: maskCpf(u.cpf) };
}

// Registra evento no prontuário veterinário calculando automaticamente a cadeia SHA-256
function insertProntuarioEventoSeguro({
  animal_id, custodia_id = null, autor_id, tipo, titulo, descricao = null,
  dados_json = null, ocorrido_em, proxima_data = null, profissional = null,
  crmv = null, clinica = null, custo_centavos = 0, visibilidade = 'publico', retifica_id = null
}) {
  const hashAnterior = getUltimoHashProntuario(animal_id);
  const tituloFinal = String(titulo).trim();
  const descricaoFinal = descricao ? String(descricao).trim() : null;
  const hashSha256 = computeProntuarioSha256({
    animal_id, custodia_id, autor_id, tipo, titulo: tituloFinal, descricao: descricaoFinal, dados_json,
    ocorrido_em, proxima_data, profissional, crmv, clinica, custo_centavos, visibilidade, retifica_id
  }, hashAnterior, PRONTUARIO_HASH_VERSAO_ATUAL);

  const result = db.prepare(`
    INSERT INTO prontuario_eventos (
      animal_id, custodia_id, autor_id, tipo, titulo, descricao, dados_json,
      ocorrido_em, proxima_data, profissional, crmv, clinica, custo_centavos,
      visibilidade, retifica_id, hash_anterior, hash_sha256, hash_versao
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    animal_id, custodia_id, autor_id, tipo, tituloFinal, descricaoFinal,
    dados_json, ocorrido_em, proxima_data, profissional, crmv, clinica,
    custo_centavos, visibilidade, retifica_id, hashAnterior, hashSha256, PRONTUARIO_HASH_VERSAO_ATUAL
  );

  return {
    id: Number(result.lastInsertRowid),
    hash_anterior: hashAnterior,
    hash_sha256: hashSha256
  };
}

// Recalcula e verifica toda a cadeia de integridade SHA-256 do prontuário de um animal
function verifyProntuarioIntegrity(petId) {
  const eventos = db.prepare('SELECT * FROM prontuario_eventos WHERE animal_id = ? ORDER BY id ASC').all(petId);
  let expectedPrev = 'GENESIS';
  const adulterados = [];

  for (const ev of eventos) {
    const recomputed = computeProntuarioSha256(ev, expectedPrev, ev.hash_versao || 1);
    const linkOk = ev.hash_anterior === expectedPrev;
    const hashOk = ev.hash_sha256 && ev.hash_sha256.length === recomputed.length &&
      crypto.timingSafeEqual(Buffer.from(ev.hash_sha256), Buffer.from(recomputed));

    if (!linkOk || !hashOk) {
      adulterados.push({
        evento_id: ev.id,
        titulo: ev.titulo,
        hash_armazenado: ev.hash_sha256 || null,
        hash_recalculado: recomputed,
        quebra_cadeia: !linkOk
      });
    }
    expectedPrev = ev.hash_sha256 || recomputed;
  }

  return {
    algoritmo: 'SHA-256 (Hash Chain)',
    total_eventos_verificados: eventos.length,
    integridade_integra: adulterados.length === 0,
    selo_raiz_sha256: eventos.length > 0 ? (eventos[eventos.length - 1].hash_sha256 || expectedPrev) : null,
    eventos_adulterados: adulterados
  };
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ erro: 'Usuário não autenticado.', codigo: 401 });
    }
    // Administradores possuem acesso a todas as operações de ONG
    const hasPermission = allowedRoles.includes(req.user.perfil) || req.user.perfil === 'admin';
    if (!hasPermission) {
      return res.status(403).json({
        erro: `Acesso negado. Seu perfil ('${req.user.perfil}') não possui permissão para executar esta operação. Perfis permitidos: [${allowedRoles.join(', ')}].`,
        codigo: 403
      });
    }
    next();
  };
}

// ============================================================================
// MAPEADORES DE MODELOS (RELACIONAL <-> JSON DA API / FRONTEND)
// ============================================================================
function formatPetRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    nome: row.nome,
    especie: row.especie,
    raca: row.raca,
    idade: row.idade,
    porte: row.porte,
    sexo: row.sexo,
    distancia: row.distancia,
    descricao: row.descricao,
    foto_url: row.foto_url,
    status: row.status,
    ong_id: row.ong_id,
    ong_nome: row.ong_nome,
    data_resgate: row.data_resgate || null,
    local_resgate: row.local_resgate || null,
    origem_resgate: row.origem_resgate || 'rua',
    condicao_inicial: row.condicao_inicial || null,
    nascimento_estimado: row.nascimento_estimado || null,
    microchip: row.microchip || null,
    castrado: Boolean(row.castrado),
    vacinado: Boolean(row.vacinado),
    vermifugado: Boolean(row.vermifugado),
    peso_atual_kg: row.peso_atual_kg ? Number(row.peso_atual_kg) : null,
    pendencias_saude: row.pendencias_saude || null,
    resumo_saude: {
      castrado: Boolean(row.castrado),
      vacinado: Boolean(row.vacinado),
      vermifugado: Boolean(row.vermifugado),
      microchip: row.microchip || null,
      peso_atual_kg: row.peso_atual_kg ? Number(row.peso_atual_kg) : null,
      pendencias: row.pendencias_saude || null
    },
    criado_em: row.criado_em,
    // Compatibilidade com telas legadas do frontend
    name: row.nome,
    species: row.especie,
    breed: row.raca,
    age: row.idade,
    size: row.porte,
    gender: row.sexo,
    dist: row.distancia,
    desc: row.descricao,
    about: row.descricao,
    img: row.foto_url,
    ong: row.ong_nome
  };
}

// ============================================================================
// RESUMO DE SAÚDE (peso, vacinas, vermífugos, consultas e cuidados pendentes)
// Calculado a partir dos eventos do prontuário que o usuário pode ver.
// ============================================================================
function parseDadosEvento(e) {
  const raw = e.dados !== undefined ? e.dados : e.dados_json;
  if (!raw) return {};
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(raw) || {}; } catch (_) { return {}; }
}

function nomeItemSaude(e, dados) {
  if (e.tipo === 'vacina') return dados.vacina || String(e.titulo || '').replace(/^vacina:\s*/i, '') || 'Vacina';
  if (e.tipo === 'vermifugo') return dados.vermifugo || dados.medicamento || String(e.titulo || '').replace(/^verm[ií]fugo:\s*/i, '') || 'Vermífugo';
  if (e.tipo === 'consulta') return 'Consulta de retorno';
  return e.titulo || e.tipo;
}

// "V10 Vanguard (1ª Dose)" e "V10 Vanguard" contam como a mesma vacina
function chaveSerieSaude(e, nome) {
  if (e.tipo === 'consulta') return 'consulta';
  const base = String(nome).toLowerCase().replace(/\(.*?\)/g, '').replace(/\b(\d+[ªa]?\s*dose|refor[çc]o( anual)?)\b/g, '').replace(/\s+/g, ' ').trim();
  return `${e.tipo}:${base}`;
}

function diasEntre(isoA, isoB) {
  return Math.round((new Date(`${isoB}T00:00:00Z`) - new Date(`${isoA}T00:00:00Z`)) / 86400000);
}

function calcularResumoSaude(eventos, hoje = new Date().toISOString().slice(0, 10)) {
  const ordenados = eventos.slice().sort((a, b) =>
    String(a.ocorrido_em).localeCompare(String(b.ocorrido_em)) || (a.id || 0) - (b.id || 0));

  const pesos = [];
  const series = new Map();
  let vacinasAplicadas = 0;
  let ultimoVermifugo = null;
  let ultimaConsulta = null;

  for (const e of ordenados) {
    const dados = parseDadosEvento(e);
    const peso = Number(dados.peso_kg);
    if ((e.tipo === 'peso' || e.tipo === 'triagem' || e.tipo === 'consulta') && Number.isFinite(peso) && peso > 0) {
      pesos.push({ data: e.ocorrido_em, kg: peso });
    }
    if (e.tipo === 'vacina') vacinasAplicadas++;
    if (e.tipo === 'vermifugo') ultimoVermifugo = e;
    if (e.tipo === 'consulta') ultimaConsulta = e;
    if (['vacina', 'vermifugo', 'consulta'].includes(e.tipo)) {
      const nome = nomeItemSaude(e, dados);
      // O registro mais recente de cada série define a próxima data (ou encerra a série)
      series.set(chaveSerieSaude(e, nome), { e, nome });
    }
  }

  const cuidados = [];
  for (const { e, nome } of series.values()) {
    if (!e.proxima_data) continue;
    const dias = diasEntre(hoje, e.proxima_data);
    cuidados.push({
      tipo: e.tipo,
      nome,
      data_prevista: e.proxima_data,
      dias_restantes: dias,
      ultimo_em: e.ocorrido_em,
      situacao: dias < 0 ? 'atrasado' : dias <= 14 ? 'proximo' : 'agendado',
      evento_id: e.id
    });
  }
  cuidados.sort((a, b) => a.dias_restantes - b.dias_restantes);

  const atual = pesos.length ? pesos[pesos.length - 1] : null;
  const anterior = pesos.length > 1 ? pesos[pesos.length - 2] : null;
  return {
    peso: {
      atual_kg: atual ? atual.kg : null,
      medido_em: atual ? atual.data : null,
      anterior_kg: anterior ? anterior.kg : null,
      variacao_kg: atual && anterior ? Math.round((atual.kg - anterior.kg) * 100) / 100 : null,
      serie: pesos
    },
    vacinas: {
      aplicadas: vacinasAplicadas,
      atrasadas: cuidados.filter(c => c.tipo === 'vacina' && c.situacao === 'atrasado').length
    },
    vermifugo: {
      ultimo_em: ultimoVermifugo ? ultimoVermifugo.ocorrido_em : null,
      proxima_data: ultimoVermifugo ? ultimoVermifugo.proxima_data || null : null
    },
    consulta: {
      ultima_em: ultimaConsulta ? ultimaConsulta.ocorrido_em : null,
      retorno: ultimaConsulta ? ultimaConsulta.proxima_data || null : null
    },
    cuidados,
    atrasados: cuidados.filter(c => c.situacao === 'atrasado').length
  };
}

function formatMatchRow(row) {
  if (!row) return null;
  const petRow = db.prepare('SELECT * FROM animais WHERE id = ?').get(row.animal_id);
  const rawAdopter = db.prepare('SELECT id, nome, email, telefone, cpf, avatar_url FROM usuarios WHERE id = ?').get(row.adotante_id);
  const adopterRow = sanitizeUserDto(rawAdopter);
  const msgRows = db.prepare('SELECT * FROM mensagens WHERE match_id = ? ORDER BY id ASC').all(row.id);

  const messages = msgRows.map(m => ({
    id: m.id,
    match_id: m.match_id,
    remetente_id: m.remetente_id,
    remetente_perfil: m.remetente_perfil,
    texto: m.texto,
    is_termo: Boolean(m.is_termo),
    horario: m.horario,
    criado_em: m.criado_em,
    sender: m.remetente_perfil,
    text: m.texto,
    isTermo: Boolean(m.is_termo),
    time: m.horario
  }));

  return {
    id: row.id,
    animal_id: row.animal_id,
    adotante_id: row.adotante_id,
    status: row.status,
    termo_enviado: Boolean(row.termo_enviado),
    termo_enviado_em: row.termo_enviado_em,
    termo_assinado: Boolean(row.termo_assinado),
    assinatura_digital: row.assinatura_digital,
    termo_assinado_em: row.termo_assinado_em,
    hash_integridade_sha256: row.hash_integridade_sha256 || null,
    questionario: parseQuestionario(row.questionario_json),
    data_match: row.data_match,
    criado_em: row.criado_em,
    animal: formatPetRow(petRow),
    adotante: adopterRow || null,
    mensagens: messages,
    petId: row.animal_id,
    petName: petRow ? petRow.nome : 'Pet',
    petImg: petRow ? petRow.foto_url : '',
    ongName: petRow ? petRow.ong_nome : 'ONG Patinhas',
    userName: adopterRow ? adopterRow.nome : 'Adotante',
    userId: row.adotante_id,
    userAvatar: adopterRow && adopterRow.avatar_url ? adopterRow.avatar_url : null,
    date: row.data_match,
    termoEnviado: Boolean(row.termo_enviado),
    termoEnviadoAt: row.termo_enviado_em,
    termoAssinado: Boolean(row.termo_assinado),
    assinaturaNome: row.assinatura_digital,
    termoAssinadoAt: row.termo_assinado_em,
    messages
  };
}

// ============================================================================
// 1. ROTAS DE AUTENTICAÇÃO E CONTROLE DE ACESSO (/api/auth)
// ============================================================================

// POST /api/auth/register - Cadastro real de usuário no banco SQLite
app.post('/api/auth/register', (req, res) => {
  try {
    const { nome, cpf, telefone, email, senha, avatar_url } = req.body || {};

    if (!nome || String(nome).trim().length < 3) {
      return res.status(400).json({ erro: 'O campo "nome" é obrigatório e deve ter pelo menos 3 caracteres.', codigo: 400 });
    }
    if (!email || !String(email).includes('@')) {
      return res.status(400).json({ erro: 'Informe um endereço de "email" válido.', codigo: 400 });
    }
    if (!senha || String(senha).length < 8) {
      return res.status(400).json({ erro: 'A "senha" deve possuir no mínimo 8 caracteres.', codigo: 400 });
    }

    // Regra de Segurança (SEC-01): Registro público sempre cadastra 'adotante'.
    // Perfis de ONG e Administrador são provisionados de forma controlada/administrativa.
    const role = 'adotante';
    const cleanEmail = String(email).trim().toLowerCase();

    const existing = db.prepare('SELECT id FROM usuarios WHERE lower(email) = ?').get(cleanEmail);
    if (existing) {
      return res.status(409).json({
        erro: 'Já existe um usuário cadastrado com este e-mail.',
        codigo: 409
      });
    }

    const senhaHash = hashPassword(senha);
    // Sem foto enviada, o app mostra as iniciais do nome (não usa foto de banco de imagens)
    const defaultAvatar = null;

    const result = db.prepare(`
      INSERT INTO usuarios (nome, cpf, telefone, email, senha_hash, perfil, avatar_url)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(nome).trim(),
      cpf ? String(cpf).trim() : null,
      telefone ? String(telefone).trim() : null,
      cleanEmail,
      senhaHash,
      role,
      avatar_url || defaultAvatar
    );

    const userId = Number(result.lastInsertRowid);
    const rawNewUser = db.prepare('SELECT id, nome, cpf, telefone, email, perfil, avatar_url, criado_em FROM usuarios WHERE id = ?').get(userId);
    const newUser = sanitizeUserDto(rawNewUser);
    const token = generateToken(newUser);

    recordAuditLog({
      evento: 'USUARIO_CADASTRADO',
      categoria: 'AUTENTICACAO',
      usuario_id: userId,
      email_referencia: cleanEmail,
      ip_origem: req.ip || req.socket.remoteAddress
    });

    return res.status(201).json({
      mensagem: 'Usuário cadastrado com sucesso!',
      token,
      usuario: newUser
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro interno ao cadastrar usuário.', codigo: 500 });
  }
});

// POST /api/auth/login - Autenticação real de usuário e emissão de JWT
app.post('/api/auth/login', loginRateLimiter, (req, res) => {
  try {
    const { email, senha } = req.body || {};
    if (!email || !senha) {
      return res.status(400).json({
        erro: 'Os campos "email" e "senha" são obrigatórios.',
        codigo: 400
      });
    }

    const cleanEmail = String(email).trim().toLowerCase();
    const userRow = db.prepare('SELECT * FROM usuarios WHERE lower(email) = ?').get(cleanEmail);

    if (!userRow || !verifyPassword(senha, userRow.senha_hash)) {
      if (req._loginRateRecord) {
        req._loginRateRecord.count++;
        failedLoginAttempts.set(req._loginRateKey, req._loginRateRecord);
      }
      if (req._loginIpRecord) {
        req._loginIpRecord.count++;
        failedLoginAttempts.set(req._loginIpKey, req._loginIpRecord);
      }
      recordAuditLog({
        evento: 'LOGIN_FALHA',
        categoria: 'AUTENTICACAO',
        email_referencia: cleanEmail,
        ip_origem: req.ip || req.socket.remoteAddress
      });
      return res.status(401).json({
        erro: 'Credenciais inválidas. Verifique seu e-mail e senha.',
        codigo: 401
      });
    }

    // Login bem-sucedido: limpa histórico de falhas
    if (req._loginRateKey) {
      failedLoginAttempts.delete(req._loginRateKey);
    }

    const usuario = {
      id: userRow.id,
      nome: userRow.nome,
      cpf: maskCpf(userRow.cpf),
      telefone: userRow.telefone,
      email: userRow.email,
      perfil: userRow.perfil,
      avatar_url: userRow.avatar_url,
      criado_em: userRow.criado_em
    };

    recordAuditLog({
      evento: 'LOGIN_SUCESSO',
      categoria: 'AUTENTICACAO',
      usuario_id: usuario.id,
      email_referencia: usuario.email,
      ip_origem: req.ip || req.socket.remoteAddress
    });

    const token = generateToken(usuario);
    return res.status(200).json({
      mensagem: 'Autenticação realizada com sucesso!',
      token,
      usuario
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro interno ao autenticar usuário.', codigo: 500 });
  }
});

// GET /api/auth/me - Dados do usuário autenticado
app.get('/api/auth/me', authenticateToken, (req, res) => {
  return res.status(200).json({ usuario: req.user });
});

// GET /api/users - Lista usuários com mascaramento LGPD (Exclusivo para perfil ONG e Admin)
app.get('/api/users', authenticateToken, requireRole('ong', 'admin'), (req, res) => {
  const users = db.prepare('SELECT id, nome, cpf, telefone, email, perfil, avatar_url, criado_em FROM usuarios ORDER BY id ASC').all();
  return res.status(200).json(users.map(sanitizeUserDto));
});

// ============================================================================
// 2. ROTAS DE ANIMAIS / PETS (/api/pets)
// ============================================================================

// GET /api/pets - Lista todos os animais (com filtros opcionais de status e especie)
app.get('/api/pets', (req, res) => {
  try {
    const { status, especie } = req.query;
    let sql = 'SELECT * FROM animais WHERE 1=1';
    const params = [];

    if (status) {
      sql += ' AND status = ?';
      params.push(status);
    }
    if (especie) {
      sql += ' AND lower(especie) = lower(?)';
      params.push(especie);
    }
    sql += ' ORDER BY id DESC';

    const rows = db.prepare(sql).all(...params);
    return res.status(200).json(rows.map(formatPetRow));
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao listar animais.', codigo: 500 });
  }
});

// GET /api/pets/:id - Detalhes de um animal específico
app.get('/api/pets/:id', (req, res) => {
  const petId = Number(req.params.id);
  if (Number.isNaN(petId)) {
    return res.status(400).json({ erro: 'ID do animal inválido.', codigo: 400 });
  }
  const row = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
  if (!row) {
    return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });
  }
  return res.status(200).json(formatPetRow(row));
});

// POST /api/pets - Cadastra novo animal (Exclusivo perfil ONG / Protetor / Admin)
app.post('/api/pets', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const body = req.body || {};
    const nome = body.nome || body.name;
    const especie = body.especie || 'Cachorro';
    const raca = body.raca || body.breed;
    const idade = body.idade || body.age;
    const porte = body.porte || body.size || 'Médio';
    const sexo = body.sexo || body.gender || 'Macho';
    const distancia = body.distancia || body.dist || '3km';
    const descricao = body.descricao || body.desc || 'Animal dócil, vacinado e pronto para adoção responsável.';
    const foto_url = body.foto_url || body.img;
    const ong_nome = body.ong_nome || body.ong || req.user.nome || 'ONG Patinhas';
    const data_resgate = body.data_resgate || new Date().toISOString().split('T')[0];
    const local_resgate = body.local_resgate || 'Natal/RN';
    const microchip = body.microchip || null;
    const castrado = body.castrado ? 1 : 0;
    const vacinado = body.vacinado ? 1 : 0;
    const vermifugado = body.vermifugado ? 1 : 0;
    const peso_atual_kg = body.peso_atual_kg ? Number(body.peso_atual_kg) : null;

    if (!nome || String(nome).trim().length < 2) {
      return res.status(400).json({ erro: 'O campo "nome" do animal é obrigatório e deve ter no mínimo 2 caracteres.', codigo: 400 });
    }
    if (!raca) {
      return res.status(400).json({ erro: 'O campo "raca" é obrigatório.', codigo: 400 });
    }
    if (!idade) {
      return res.status(400).json({ erro: 'O campo "idade" é obrigatório.', codigo: 400 });
    }
    if (!foto_url || !isValidImageUrl(foto_url)) {
      return res.status(400).json({ erro: 'O campo "foto_url" deve ser uma URL válida de imagem (http, https ou data:image).', codigo: 400 });
    }

    const validSpecies = ['Cachorro', 'Gato', 'Outro'];
    const finalSpecies = validSpecies.includes(especie) ? especie : 'Cachorro';

    const validSizes = ['Pequeno', 'Médio', 'Grande'];
    const finalSize = validSizes.includes(porte) ? porte : 'Médio';

    const validGenders = ['Macho', 'Fêmea'];
    const finalGender = validGenders.includes(sexo) ? sexo : 'Macho';

    const newPetId = runInTransaction(() => {
    const result = db.prepare(`
      INSERT INTO animais (
        nome, especie, raca, idade, porte, sexo, distancia, descricao, foto_url, status,
        ong_id, ong_nome, data_resgate, local_resgate, microchip, castrado, vacinado, vermifugado, peso_atual_kg
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'disponivel', ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(nome).trim(),
      finalSpecies,
      String(raca).trim(),
      String(idade).trim(),
      finalSize,
      finalGender,
      String(distancia).trim(),
      String(descricao).trim(),
      String(foto_url),
      req.user.id,
      String(ong_nome).trim(),
      String(data_resgate),
      String(local_resgate),
      microchip,
      castrado,
      vacinado,
      vermifugado,
      peso_atual_kg
    );

    const petIdCriado = Number(result.lastInsertRowid);

    // Registra custódia inicial
    const custTipo = req.user.perfil === 'protetor' ? 'resgatador' : 'ong';
    db.prepare('INSERT INTO custodias (animal_id, responsavel_id, tipo, inicio) VALUES (?, ?, ?, ?)').run(petIdCriado, req.user.id, custTipo, data_resgate);
    return petIdCriado;
    });

    const newPet = db.prepare('SELECT * FROM animais WHERE id = ?').get(newPetId);
    return res.status(201).json(formatPetRow(newPet));
  } catch (err) {
    return res.status(500).json({ erro: 'Erro interno ao cadastrar animal.', codigo: 500 });
  }
});

// PUT /api/pets/:id - Atualiza dados de um animal (Exclusivo ONG/Protetor dona ou Admin)
app.put('/api/pets/:id', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const petId = Number(req.params.id);
    if (Number.isNaN(petId)) {
      return res.status(400).json({ erro: 'ID do animal inválido.', codigo: 400 });
    }

    const existing = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    if (!existing) {
      return res.status(404).json({ erro: 'Animal não encontrado para atualização.', codigo: 404 });
    }

    // Verificação de Propriedade (SEC-16): ONG só altera seus próprios animais
    if (req.user.perfil !== 'admin' && existing.ong_id !== req.user.id) {
      return res.status(403).json({
        erro: 'Acesso negado. Você só pode gerenciar os animais cadastrados pela sua própria organização.',
        codigo: 403
      });
    }

    const body = req.body || {};

    // Validações estritas de domínio (SEC-19, SEC-20)
    if (body.status !== undefined && !['resgatado', 'em_tratamento', 'disponivel', 'em_processo', 'adotado'].includes(body.status)) {
      return res.status(400).json({ erro: 'Status inválido. Valores permitidos: resgatado, em_tratamento, disponivel, em_processo, adotado.', codigo: 400 });
    }
    if (body.especie !== undefined && !['Cachorro', 'Gato', 'Outro'].includes(body.especie)) {
      return res.status(400).json({ erro: 'Espécie inválida. Valores permitidos: Cachorro, Gato, Outro.', codigo: 400 });
    }
    if (body.porte !== undefined && !['Pequeno', 'Médio', 'Grande'].includes(body.porte)) {
      return res.status(400).json({ erro: 'Porte inválido. Valores permitidos: Pequeno, Médio, Grande.', codigo: 400 });
    }
    if (body.sexo !== undefined && !['Macho', 'Fêmea'].includes(body.sexo)) {
      return res.status(400).json({ erro: 'Sexo inválido. Valores permitidos: Macho, Fêmea.', codigo: 400 });
    }
    if (body.foto_url !== undefined && !isValidImageUrl(body.foto_url)) {
      return res.status(400).json({ erro: 'O campo "foto_url" deve ser uma URL válida de imagem.', codigo: 400 });
    }

    const nome = body.nome || body.name || existing.nome;
    const especie = body.especie || existing.especie;
    const raca = body.raca || body.breed || existing.raca;
    const idade = body.idade || body.age || existing.idade;
    const porte = body.porte || body.size || existing.porte;
    const sexo = body.sexo || body.gender || existing.sexo;
    const distancia = body.distancia || body.dist || existing.distancia;
    const descricao = body.descricao || body.desc || existing.descricao;
    const foto_url = body.foto_url || body.img || existing.foto_url;
    const status = body.status || existing.status;
    const microchip = body.microchip !== undefined ? body.microchip : existing.microchip;
    const castrado = body.castrado !== undefined ? (body.castrado ? 1 : 0) : existing.castrado;
    const vacinado = body.vacinado !== undefined ? (body.vacinado ? 1 : 0) : existing.vacinado;
    const vermifugado = body.vermifugado !== undefined ? (body.vermifugado ? 1 : 0) : existing.vermifugado;
    const peso_atual_kg = body.peso_atual_kg !== undefined ? (body.peso_atual_kg ? Number(body.peso_atual_kg) : null) : existing.peso_atual_kg;
    const pendencias_saude = body.pendencias_saude !== undefined ? body.pendencias_saude : existing.pendencias_saude;

    db.prepare(`
      UPDATE animais
      SET nome = ?, especie = ?, raca = ?, idade = ?, porte = ?, sexo = ?, distancia = ?, descricao = ?, foto_url = ?, status = ?,
          microchip = ?, castrado = ?, vacinado = ?, vermifugado = ?, peso_atual_kg = ?, pendencias_saude = ?
      WHERE id = ?
    `).run(nome, especie, raca, idade, porte, sexo, distancia, descricao, foto_url, status, microchip, castrado, vacinado, vermifugado, peso_atual_kg, pendencias_saude, petId);

    const updated = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    return res.status(200).json(formatPetRow(updated));
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao atualizar animal.', codigo: 500 });
  }
});

// DELETE /api/pets/:id - Remove um animal do catálogo (Exclusivo ONG/Protetor dona ou Admin)
app.delete('/api/pets/:id', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const petId = Number(req.params.id);
    if (Number.isNaN(petId)) {
      return res.status(400).json({ erro: 'ID do animal inválido.', codigo: 400 });
    }

    const existing = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    if (!existing) {
      return res.status(404).json({ erro: 'Animal não encontrado para exclusão.', codigo: 404 });
    }

    // Verificação de Propriedade (SEC-16)
    if (req.user.perfil !== 'admin' && existing.ong_id !== req.user.id) {
      return res.status(403).json({
        erro: 'Acesso negado. Você só pode excluir os animais cadastrados pela sua própria organização.',
        codigo: 403
      });
    }

    // Prontuário é append-only e termos de adoção são registros jurídicos: um animal com
    // histórico não pode ser apagado (o CASCADE apagaria tudo). Basta alterar o status.
    const temProntuario = db.prepare('SELECT 1 FROM prontuario_eventos WHERE animal_id = ? LIMIT 1').get(petId);
    const temAdocoes = db.prepare('SELECT 1 FROM adocoes_matches WHERE animal_id = ? LIMIT 1').get(petId);
    if (temProntuario || temAdocoes) {
      return res.status(409).json({
        erro: 'Este animal possui prontuário ou processos de adoção registrados e não pode ser excluído. Altere o status do animal em vez de excluí-lo.',
        codigo: 409
      });
    }

    db.prepare('DELETE FROM animais WHERE id = ?').run(petId);
    return res.status(200).json({
      mensagem: `Animal "${existing.nome}" (ID ${petId}) removido com sucesso.`,
      id: petId
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao excluir animal.', codigo: 500 });
  }
});

// ============================================================================
// 3. ROTAS DE ADOÇÕES / MATCHES E MÁQUINA DE ESTADOS (/api/matches)
// Estados do Fluxo: pendente -> termo_enviado -> termo_assinado -> aprovado | rejeitado
// ============================================================================

// GET /api/matches - Lista matches (ONG/Admin vê todos; Adotante vê apenas os seus)
app.get('/api/matches', authenticateToken, (req, res) => {
  try {
    let rows;
    if (req.user.perfil === 'admin') {
      rows = db.prepare('SELECT * FROM adocoes_matches ORDER BY id DESC').all();
    } else {
      // ONG/Protetor veem os processos dos animais que gerenciam; todos veem as próprias solicitações
      rows = db.prepare(`
        SELECT m.* FROM adocoes_matches m
        JOIN animais a ON m.animal_id = a.id
        WHERE m.adotante_id = ? OR a.ong_id = ?
        ORDER BY m.id DESC
      `).all(req.user.id, req.user.id);
    }
    return res.status(200).json(rows.map(formatMatchRow));
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao consultar matches.', codigo: 500 });
  }
});

// POST /api/matches - Cria um novo Match (Swipe Like no animal)
app.post('/api/matches', authenticateToken, (req, res) => {
  try {
    const animalId = Number(req.body.animal_id || req.body.petId);
    if (!animalId || Number.isNaN(animalId)) {
      return res.status(400).json({ erro: 'O campo "animal_id" é obrigatório.', codigo: 400 });
    }

    const pet = db.prepare('SELECT * FROM animais WHERE id = ?').get(animalId);
    if (!pet) {
      return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });
    }
    if (pet.status === 'adotado') {
      return res.status(422).json({
        erro: 'Este animal já foi adotado e não aceita novas solicitações.',
        codigo: 422
      });
    }

    // Regra de Negócio RBAC: Contas institucionais (ONG/Admin) não são adotantes
    if (req.user.perfil === 'ong' || req.user.perfil === 'admin') {
      return res.status(403).json({
        erro: 'Contas institucionais de ONG/Administrador não podem solicitar adoção de animais. Use uma conta de adotante.',
        codigo: 403
      });
    }

    // Regra de Negócio Ownership: Um protetor ou tutor não pode solicitar adoção do seu próprio pet
    if (pet.ong_id === req.user.id) {
      return res.status(422).json({
        erro: 'Você não pode solicitar a adoção de um animal sob custódia da sua própria organização.',
        codigo: 422
      });
    }

    const existingMatch = db.prepare('SELECT * FROM adocoes_matches WHERE animal_id = ? AND adotante_id = ?').get(animalId, req.user.id);
    if (existingMatch) {
      const erro = existingMatch.status === 'rejeitado'
        ? 'Seu pedido de adoção para este animal não foi aprovado pela ONG.'
        : existingMatch.status === 'aprovado'
          ? 'Você já adotou este animal.'
          : 'Você já possui um pedido de adoção em andamento para este animal.';
      return res.status(409).json({
        erro,
        codigo: 409,
        match: formatMatchRow(existingMatch)
      });
    }

    const questionario = validarQuestionario(req.body.questionario);
    if (!questionario.ok) {
      return res.status(400).json({ erro: questionario.erro, codigo: 400 });
    }

    const dataMatch = new Date().toLocaleDateString('pt-BR');
    const result = db.prepare(`
      INSERT INTO adocoes_matches (animal_id, adotante_id, status, termo_enviado, termo_assinado, data_match, questionario_json)
      VALUES (?, ?, 'pendente', 0, 0, ?, ?)
    `).run(animalId, req.user.id, dataMatch, questionario.valor ? JSON.stringify(questionario.valor) : null);

    const matchId = Number(result.lastInsertRowid);
    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    // Atualiza status do animal para 'em_processo' (BUG-03)
    if (pet.status === 'disponivel') {
      db.prepare("UPDATE animais SET status = 'em_processo' WHERE id = ?").run(animalId);
    }

    // Mensagem automática de boas-vindas da ONG
    db.prepare(`
      INSERT INTO mensagens (match_id, remetente_id, remetente_perfil, texto, is_termo, horario)
      VALUES (?, ?, 'ong', ?, 0, ?)
    `).run(
      matchId,
      pet.ong_id,
      `Olá, ${req.user.nome}! Ficamos muito felizes pelo seu interesse no(a) ${pet.nome}! Como podemos te ajudar no processo de adoção?`,
      nowTime
    );

    const createdMatch = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    return res.status(201).json(formatMatchRow(createdMatch));
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao registrar match.', codigo: 500 });
  }
});

// POST /api/matches/:id/enviar-termo - Transição: pendente -> termo_enviado (Exclusivo ONG / Admin)
app.post('/api/matches/:id/enviar-termo', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const matchId = Number(req.params.id);
    const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    if (!match) {
      return res.status(404).json({ erro: 'Processo de adoção (Match) não encontrado.', codigo: 404 });
    }

    const pet = getPetOfMatch(match);
    if (!canManagePet(req.user, pet)) {
      return res.status(403).json({ erro: 'Acesso negado. Apenas o gestor responsável por este animal pode enviar o termo.', codigo: 403 });
    }

    if (match.status !== 'pendente') {
      return res.status(422).json({
        erro: `Transição de estado inválida: o termo só pode ser enviado a partir do estado "pendente" (estado atual: "${match.status}").`,
        codigo: 422
      });
    }

    const nowIso = new Date().toISOString();
    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    db.prepare(`
      UPDATE adocoes_matches
      SET status = 'termo_enviado', termo_enviado = 1, termo_enviado_em = ?
      WHERE id = ?
    `).run(nowIso, matchId);

    // Registra mensagem contendo o termo oficial se ainda não existir
    const existingTermMsg = db.prepare('SELECT id FROM mensagens WHERE match_id = ? AND is_termo = 1').get(matchId);
    if (!existingTermMsg) {
      db.prepare(`
        INSERT INTO mensagens (match_id, remetente_id, remetente_perfil, texto, is_termo, horario)
        VALUES (?, ?, 'ong', ?, 1, ?)
      `).run(
        matchId,
        req.user.id,
        `[TERMO DE ADOÇÃO RESPONSÁVEL]\nClique no botão abaixo para ler o contrato e realizar a assinatura digital para adoção de ${pet ? pet.nome : 'seu novo pet'}.`,
        nowTime
      );
    }

    const updated = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    return res.status(200).json({
      mensagem: 'Termo de Adoção Responsável enviado com sucesso ao adotante!',
      match: formatMatchRow(updated)
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao enviar termo de adoção.', codigo: 500 });
  }
});

// POST /api/matches/:id/assinar-termo - Transição: termo_enviado -> termo_assinado (Apenas o Adotante)
app.post('/api/matches/:id/assinar-termo', authenticateToken, (req, res) => {
  try {
    const matchId = Number(req.params.id);
    const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    if (!match) {
      return res.status(404).json({ erro: 'Processo de adoção (Match) não encontrado.', codigo: 404 });
    }

    // Regra de Integridade Jurídica (SEC-17): Apenas o adotante titular do match pode assinar o contrato
    if (match.adotante_id !== req.user.id) {
      return res.status(403).json({
        erro: 'Acesso negado. Apenas o próprio adotante titular deste processo pode assinar digitalmente o termo de adoção.',
        codigo: 403
      });
    }

    if (match.status !== 'termo_enviado' || !match.termo_enviado) {
      return res.status(422).json({
        erro: `Transição de estado inválida: só é possível assinar um termo enviado e ainda não assinado (estado atual: "${match.status}").`,
        codigo: 422
      });
    }

    const assinatura = (req.body && (req.body.assinatura_digital || req.body.assinaturaNome)) || req.user.nome;
    if (!assinatura || String(assinatura).trim().length < 3) {
      return res.status(400).json({
        erro: 'Informe o nome completo válido no campo "assinatura_digital" para assinar o documento.',
        codigo: 400
      });
    }

    const nowIso = new Date().toISOString();
    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const assinaturaTrim = String(assinatura).trim();
    const hashSha256 = computeTermoSha256({
      id: matchId,
      animal_id: match.animal_id,
      adotante_id: match.adotante_id,
      assinatura_digital: assinaturaTrim,
      termo_assinado_em: nowIso
    });

    db.prepare(`
      UPDATE adocoes_matches
      SET status = 'termo_assinado', termo_assinado = 1, assinatura_digital = ?, termo_assinado_em = ?, hash_integridade_sha256 = ?
      WHERE id = ?
    `).run(assinaturaTrim, nowIso, hashSha256, matchId);

    db.prepare(`
      INSERT INTO mensagens (match_id, remetente_id, remetente_perfil, texto, is_termo, horario)
      VALUES (?, ?, 'user', ?, 0, ?)
    `).run(
      matchId,
      req.user.id,
      `Assinei o Termo de Adoção Responsável como "${assinaturaTrim}". Aguardo a avaliação final da ONG.`,
      nowTime
    );

    recordAuditLog({
      evento: 'ASSINATURA_TERMO_SHA256',
      categoria: 'INTEGRIDADE',
      usuario_id: req.user.id,
      email_referencia: req.user.email,
      ip_origem: req.ip || req.socket.remoteAddress,
      detalhes: { match_id: matchId, animal_id: match.animal_id, hash_sha256: hashSha256 }
    });

    const updated = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    return res.status(200).json({
      mensagem: 'Termo de Adoção assinado digitalmente com selo criptográfico SHA-256!',
      hash_integridade_sha256: hashSha256,
      match: formatMatchRow(updated)
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao assinar termo.', codigo: 500 });
  }
});

// GET /api/matches/:id/integridade - Verificação criptográfica SHA-256 do Termo de Adoção Assinado
app.get('/api/matches/:id/integridade', authenticateToken, (req, res) => {
  try {
    const matchId = Number(req.params.id);
    if (Number.isNaN(matchId)) {
      return res.status(400).json({ erro: 'ID do match inválido.', codigo: 400 });
    }
    const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    if (!match) {
      return res.status(404).json({ erro: 'Processo de adoção (Match) não encontrado.', codigo: 404 });
    }

    if (!canAccessMatch(req.user, match, getPetOfMatch(match))) {
      return res.status(403).json({ erro: 'Acesso negado à auditoria deste termo.', codigo: 403 });
    }

    if (!match.termo_assinado) {
      return res.status(200).json({
        match_id: match.id,
        animal_id: match.animal_id,
        algoritmo: 'SHA-256',
        integridade_integra: false,
        status_verificacao: 'PENDENTE_ASSINATURA',
        hash_armazenado: null,
        hash_recalculado: null
      });
    }

    const hashRecalculado = computeTermoSha256(match);
    const hashArmazenado = match.hash_integridade_sha256 || '';
    const integ = hashArmazenado.length === hashRecalculado.length &&
      crypto.timingSafeEqual(Buffer.from(hashArmazenado), Buffer.from(hashRecalculado));

    return res.status(200).json({
      match_id: match.id,
      animal_id: match.animal_id,
      assinatura_digital: match.assinatura_digital,
      termo_assinado_em: match.termo_assinado_em,
      algoritmo: 'SHA-256',
      hash_armazenado: hashArmazenado || null,
      hash_recalculado: hashRecalculado,
      integridade_integra: integ,
      status_verificacao: integ ? 'INTEGRO' : 'ADULTERADO'
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao verificar integridade do termo.', codigo: 500 });
  }
});

// PATCH /api/matches/:id/status - Transições da Máquina de Estados (Exclusivo ONG / Admin)
app.patch('/api/matches/:id/status', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const matchId = Number(req.params.id);
    const { status } = req.body || {};

    const validStatuses = ['pendente', 'termo_enviado', 'termo_assinado', 'aprovado', 'rejeitado'];
    if (!status || !validStatuses.includes(status)) {
      return res.status(400).json({
        erro: `Status inválido. Valores permitidos: ${validStatuses.join(', ')}.`,
        codigo: 400
      });
    }

    const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    if (!match) {
      return res.status(404).json({ erro: 'Processo de adoção (Match) não encontrado.', codigo: 404 });
    }

    const pet = getPetOfMatch(match);
    if (!canManagePet(req.user, pet)) {
      return res.status(403).json({ erro: 'Acesso negado. Apenas o gestor responsável por este animal pode decidir este processo.', codigo: 403 });
    }

    // Máquina de Estados Estrita (SEC-18). As etapas "termo_enviado" e "termo_assinado" têm rotas
    // próprias (enviar-termo pela ONG e assinar-termo pelo adotante) e não podem ser forçadas aqui.
    if (status === 'termo_enviado' || status === 'termo_assinado') {
      return res.status(422).json({
        erro: `Transição de estado inválida: use ${status === 'termo_enviado' ? 'POST /api/matches/{id}/enviar-termo' : 'POST /api/matches/{id}/assinar-termo (apenas o adotante)'} para esta etapa.`,
        codigo: 422
      });
    }

    const ALLOWED_TRANSITIONS = {
      'pendente': ['rejeitado'],
      'termo_enviado': ['rejeitado'],
      'termo_assinado': ['aprovado', 'rejeitado'],
      'aprovado': [],
      'rejeitado': []
    };

    const allowedNext = ALLOWED_TRANSITIONS[match.status] || [];
    if (!allowedNext.includes(status)) {
      return res.status(422).json({
        erro: `Transição de estado inválida: não é permitido transitar de "${match.status}" para "${status}".`,
        codigo: 422
      });
    }

    if (status === 'aprovado' && pet && pet.status === 'adotado') {
      return res.status(422).json({ erro: 'Este animal já foi adotado em outro processo.', codigo: 422 });
    }

    // Regra Estrita (BUG-01): Aprovação EXIGE termo digitalmente assinado
    if (status === 'aprovado' && !match.termo_assinado) {
      return res.status(422).json({
        erro: 'Transição de estado inválida: não é permitido aprovar a adoção antes da assinatura digital do Termo de Adoção pelo candidato (estado exigido: termo_assinado).',
        codigo: 422
      });
    }

    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    runInTransaction(() => {
    db.prepare('UPDATE adocoes_matches SET status = ? WHERE id = ?').run(status, matchId);

    if (status === 'aprovado' && pet) {
      db.prepare("UPDATE animais SET status = 'adotado' WHERE id = ?").run(pet.id);

      // Rejeição Automática de Concorrentes (BUG-02): Finaliza outros matches abertos para o mesmo animal
      db.prepare(`
        UPDATE adocoes_matches
        SET status = 'rejeitado'
        WHERE animal_id = ? AND id != ? AND status NOT IN ('aprovado', 'rejeitado')
      `).run(pet.id, matchId);

      const nowIso = new Date().toISOString();
      const hojeData = nowIso.split('T')[0];

      // Transição de Custódia: Encerra custódia da ONG/Protetor e inicia a Tutoria do Adotante
      db.prepare(`UPDATE custodias SET fim = ?, motivo_fim = 'adocao_aprovada' WHERE animal_id = ? AND fim IS NULL`).run(hojeData, pet.id);
      const novaCustodia = db.prepare(`INSERT INTO custodias (animal_id, responsavel_id, tipo, inicio) VALUES (?, ?, 'tutor', ?)`).run(pet.id, match.adotante_id, hojeData);
      const novaCustodiaId = Number(novaCustodia.lastInsertRowid);

      // Registra evento de Adoção Oficial no Prontuário Clínico Vitalício com selo SHA-256
      insertProntuarioEventoSeguro({
        animal_id: pet.id,
        custodia_id: novaCustodiaId,
        autor_id: req.user.id,
        tipo: 'adocao',
        titulo: 'Adoção Concluída Oficialmente',
        descricao: `Processo de adoção formalmente concluído. Tutela transferida para o adotante.`,
        dados_json: JSON.stringify({ match_id: matchId, tutor_id: match.adotante_id }),
        ocorrido_em: hojeData,
        visibilidade: 'publico'
      });

      // Concede o marco inicial de boas-vindas ao novo tutor
      db.prepare(`
        INSERT INTO marcos_tutor (tutor_id, animal_id, tipo, titulo, descricao, icone)
        VALUES (?, ?, 'adocao_concluida', 'Boas-vindas à família', 'Formalizou a adoção responsável e garantiu um lar seguro e amoroso.', '🏠')
      `).run(match.adotante_id, pet.id);

      // Gera código de indicação "Indique um Amigo" (um por tutor)
      const jaTemIndicacao = db.prepare('SELECT 1 FROM indicacoes_adocao WHERE tutor_id = ?').get(match.adotante_id);
      if (!jaTemIndicacao) {
        db.prepare(`INSERT OR IGNORE INTO indicacoes_adocao (tutor_id, codigo, status) VALUES (?, ?, 'gerado')`).run(match.adotante_id, gerarCodigoIndicacao(match.adotante_id));
      }

      db.prepare(`
        INSERT INTO mensagens (match_id, remetente_id, remetente_perfil, texto, is_termo, horario)
        VALUES (?, ?, 'ong', ?, 0, ?)
      `).run(
        matchId,
        req.user.id,
        `Parabéns! Sua adoção de ${pet.nome} foi aprovada pela ONG. O certificado de guarda responsável já está ativo.`,
        nowTime
      );
    } else if (status === 'rejeitado' && pet) {
      // Verifica se ainda restam outros matches ativos para o pet
      const otherActive = db.prepare("SELECT id FROM adocoes_matches WHERE animal_id = ? AND status IN ('pendente', 'termo_enviado', 'termo_assinado')").get(pet.id);
      if (!otherActive && pet.status === 'em_processo') {
        db.prepare("UPDATE animais SET status = 'disponivel' WHERE id = ?").run(pet.id);
      }
    }
    });

    const updated = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    return res.status(200).json({
      mensagem: `Status da adoção atualizado para "${status}" com sucesso!`,
      match: formatMatchRow(updated)
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao atualizar status do match.', codigo: 500 });
  }
});

// DELETE /api/matches/:id - Cancela/remove um processo de adoção
app.delete('/api/matches/:id', authenticateToken, (req, res) => {
  const matchId = Number(req.params.id);
  const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
  if (!match) {
    return res.status(404).json({ erro: 'Match não encontrado.', codigo: 404 });
  }
  const pet = getPetOfMatch(match);
  if (!canAccessMatch(req.user, match, pet)) {
    return res.status(403).json({ erro: 'Sem permissão para remover este match.', codigo: 403 });
  }
  // Termos assinados e adoções concluídas são registros jurídicos e não podem ser apagados
  if (match.status === 'termo_assinado' || match.status === 'aprovado') {
    return res.status(422).json({
      erro: `Processos com status "${match.status}" não podem ser removidos, pois guardam o termo assinado. Peça ao gestor do animal para rejeitar o processo, se for o caso.`,
      codigo: 422
    });
  }
  try {
    runInTransaction(() => {
      db.prepare('DELETE FROM adocoes_matches WHERE id = ?').run(matchId);
      // Sem outros processos ativos, o animal volta a ficar disponível
      const otherActive = db.prepare("SELECT id FROM adocoes_matches WHERE animal_id = ? AND status IN ('pendente', 'termo_enviado', 'termo_assinado')").get(match.animal_id);
      if (!otherActive && pet && pet.status === 'em_processo') {
        db.prepare("UPDATE animais SET status = 'disponivel' WHERE id = ?").run(pet.id);
      }
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao remover processo de adoção.', codigo: 500 });
  }
  return res.status(200).json({ mensagem: 'Processo de adoção removido com sucesso.', id: matchId });
});

// ============================================================================
// 4. ROTAS DE MENSAGENS DO CHAT (/api/matches/:id/messages)
// ============================================================================

// GET /api/matches/:id/messages - Histórico de mensagens do match
app.get('/api/matches/:id/messages', authenticateToken, (req, res) => {
  const matchId = Number(req.params.id);
  const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
  if (!match) {
    return res.status(404).json({ erro: 'Match não encontrado.', codigo: 404 });
  }
  if (!canAccessMatch(req.user, match, getPetOfMatch(match))) {
    return res.status(403).json({ erro: 'Acesso negado às mensagens deste chat.', codigo: 403 });
  }

  const msgs = db.prepare('SELECT * FROM mensagens WHERE match_id = ? ORDER BY id ASC').all(matchId);
  return res.status(200).json(msgs.map(m => ({
    id: m.id,
    match_id: m.match_id,
    remetente_id: m.remetente_id,
    remetente_perfil: m.remetente_perfil,
    texto: m.texto,
    is_termo: Boolean(m.is_termo),
    horario: m.horario,
    criado_em: m.criado_em,
    sender: m.remetente_perfil,
    text: m.texto,
    isTermo: Boolean(m.is_termo),
    time: m.horario
  })));
});

// POST /api/matches/:id/messages - Envia nova mensagem no chat
app.post('/api/matches/:id/messages', authenticateToken, (req, res) => {
  try {
    const matchId = Number(req.params.id);
    const match = db.prepare('SELECT * FROM adocoes_matches WHERE id = ?').get(matchId);
    if (!match) {
      return res.status(404).json({ erro: 'Match não encontrado.', codigo: 404 });
    }
    const pet = getPetOfMatch(match);
    if (!canAccessMatch(req.user, match, pet)) {
      return res.status(403).json({ erro: 'Você não tem permissão para enviar mensagens neste chat.', codigo: 403 });
    }

    const texto = req.body.texto || req.body.text;
    if (!texto || !String(texto).trim()) {
      return res.status(400).json({ erro: 'O campo "texto" da mensagem não pode ser vazio.', codigo: 400 });
    }

    // Limitação de Tamanho de Mensagem (SEC-23)
    if (String(texto).length > 5000) {
      return res.status(400).json({ erro: 'O texto da mensagem excede o limite máximo permitido (5.000 caracteres).', codigo: 400 });
    }

    // O adotante titular fala como "user"; o gestor do animal (ONG/Protetor/Admin) fala como "ong"
    const isGestor = match.adotante_id !== req.user.id && canManagePet(req.user, pet);
    const senderRole = isGestor ? 'ong' : 'user';

    // Apenas o gestor do animal pode emitir mensagens de termo (SEC-24)
    const isTermo = (isGestor && (req.body.is_termo || req.body.isTermo)) ? 1 : 0;
    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    const result = db.prepare(`
      INSERT INTO mensagens (match_id, remetente_id, remetente_perfil, texto, is_termo, horario)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(matchId, req.user.id, senderRole, String(texto).trim(), isTermo, nowTime);

    const msgRow = db.prepare('SELECT * FROM mensagens WHERE id = ?').get(Number(result.lastInsertRowid));
    return res.status(201).json({
      id: msgRow.id,
      match_id: msgRow.match_id,
      remetente_id: msgRow.remetente_id,
      remetente_perfil: msgRow.remetente_perfil,
      texto: msgRow.texto,
      is_termo: Boolean(msgRow.is_termo),
      horario: msgRow.horario,
      criado_em: msgRow.criado_em,
      sender: msgRow.remetente_perfil,
      text: msgRow.texto,
      isTermo: Boolean(msgRow.is_termo),
      time: msgRow.horario
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao enviar mensagem.', codigo: 500 });
  }
});

// ============================================================================
// 5. MÓDULO DE RESGATES, PRONTUÁRIO VETERINÁRIO E PÓS-ADOÇÃO VITALÍCIO
// ============================================================================

// POST /api/resgates - Cadastro unificado de resgate (ONG / Protetor / Admin)
app.post('/api/resgates', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const body = req.body || {};
    const nome = body.nome || body.name;
    const especie = body.especie || 'Cachorro';
    const raca = body.raca || body.breed || 'SRD';
    const idade = body.idade || body.age || 'Idade estimada';
    const porte = body.porte || body.size || 'Médio';
    const sexo = body.sexo || body.gender || 'Macho';
    const distancia = body.distancia || body.dist || '1km • Natal/RN';
    const descricao = body.descricao || body.desc || 'Animal resgatado, em acolhimento e cuidados veterinários.';
    const foto_url = body.foto_url || body.img || 'https://images.unsplash.com/photo-1543466835-00a7907e9de1?w=800&q=80';
    const data_resgate = body.data_resgate || new Date().toISOString().split('T')[0];
    const local_resgate = body.local_resgate || 'Natal/RN';
    const origem_resgate = body.origem_resgate || 'rua';
    const condicao_inicial = body.condicao_inicial || 'Resgatado em via pública necessitando de avaliação clínica.';
    const microchip = body.microchip || null;
    const castrado = body.castrado ? 1 : 0;
    const vacinado = body.vacinado ? 1 : 0;
    const vermifugado = body.vermifugado ? 1 : 0;
    const peso_atual_kg = body.peso_atual_kg ? Number(body.peso_atual_kg) : null;
    const status_inicial = ['resgatado', 'em_tratamento', 'disponivel'].includes(body.status) ? body.status : 'resgatado';
    const ong_nome = req.user.perfil === 'ong' ? req.user.nome : (body.ong_nome || `Protetor ${req.user.nome}`);

    if (!nome || String(nome).trim().length < 2) {
      return res.status(400).json({ erro: 'O campo "nome" é obrigatório e deve ter no mínimo 2 caracteres.', codigo: 400 });
    }
    if (!isValidImageUrl(foto_url)) {
      return res.status(400).json({ erro: 'O campo "foto_url" deve ser uma URL válida de imagem.', codigo: 400 });
    }

    const validSpecies = ['Cachorro', 'Gato', 'Outro'];
    const finalSpecies = validSpecies.includes(especie) ? especie : 'Cachorro';
    const validSizes = ['Pequeno', 'Médio', 'Grande'];
    const finalSize = validSizes.includes(porte) ? porte : 'Médio';
    const validGenders = ['Macho', 'Fêmea'];
    const finalGender = validGenders.includes(sexo) ? sexo : 'Macho';

    const insertPet = db.prepare(`
      INSERT INTO animais (
        nome, especie, raca, idade, porte, sexo, distancia, descricao, foto_url, status,
        ong_id, ong_nome, data_resgate, local_resgate, origem_resgate, condicao_inicial,
        microchip, castrado, vacinado, vermifugado, peso_atual_kg, pendencias_saude
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const { petId, custodiaId } = runInTransaction(() => {
    const result = insertPet.run(
      String(nome).trim(),
      finalSpecies,
      String(raca).trim(),
      String(idade).trim(),
      finalSize,
      finalGender,
      String(distancia).trim(),
      String(descricao).trim(),
      String(foto_url).trim(),
      status_inicial,
      req.user.id,
      String(ong_nome).trim(),
      String(data_resgate),
      String(local_resgate),
      String(origem_resgate),
      String(condicao_inicial),
      microchip ? String(microchip) : null,
      castrado,
      vacinado,
      vermifugado,
      peso_atual_kg,
      body.pendencias_saude || null
    );

    const petId = Number(result.lastInsertRowid);

    // 1ª Custódia: responsabilidade inicial atribuída ao usuário criador
    const custodiaTipo = req.user.perfil === 'protetor' ? 'resgatador' : 'ong';
    const custodiaResult = db.prepare(`
      INSERT INTO custodias (animal_id, responsavel_id, tipo, inicio)
      VALUES (?, ?, ?, ?)
    `).run(petId, req.user.id, custodiaTipo, data_resgate);
    const custodiaId = Number(custodiaResult.lastInsertRowid);

    // 1º Evento de Prontuário: Registro de Resgate (com Hash Chain SHA-256)
    insertProntuarioEventoSeguro({
      animal_id: petId,
      custodia_id: custodiaId,
      autor_id: req.user.id,
      tipo: 'resgate',
      titulo: 'Resgate Registrado no Sistema',
      descricao: `Animal resgatado em ${local_resgate}. Condição inicial: ${condicao_inicial}`,
      dados_json: JSON.stringify({ local: local_resgate, origem: origem_resgate, condicao: condicao_inicial }),
      ocorrido_em: data_resgate,
      visibilidade: 'publico'
    });

    // Se forneceu peso, registra o evento clínico encadeado
    if (peso_atual_kg) {
      insertProntuarioEventoSeguro({
        animal_id: petId,
        custodia_id: custodiaId,
        autor_id: req.user.id,
        tipo: 'peso',
        titulo: 'Pesagem na Entrada / Triagem',
        descricao: `Peso inicial aferido: ${peso_atual_kg} kg`,
        dados_json: JSON.stringify({ peso_kg: peso_atual_kg }),
        ocorrido_em: data_resgate,
        visibilidade: 'publico'
      });
    }
    return { petId, custodiaId };
    });

    const createdPet = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    return res.status(201).json({
      mensagem: 'Resgate registrado com sucesso e prontuário inicial criado!',
      animal: formatPetRow(createdPet),
      custodia_id: custodiaId
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro interno ao registrar resgate.', codigo: 500 });
  }
});

// POST /api/pets/:id/publicar - Disponibiliza animal para adoção após triagem (ONG / Protetor / Admin)
app.post('/api/pets/:id/publicar', authenticateToken, requireRole('ong', 'protetor', 'admin'), (req, res) => {
  try {
    const petId = Number(req.params.id);
    const pet = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    if (!pet) return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });

    if (req.user.perfil !== 'admin' && pet.ong_id !== req.user.id) {
      return res.status(403).json({ erro: 'Acesso negado. Você só pode publicar animais sob sua gestão.', codigo: 403 });
    }

    const pendencias = [];
    if (!pet.castrado) pendencias.push('Castração pendente');
    if (!pet.vacinado) pendencias.push('Vacinação pendente');
    if (!pet.vermifugado) pendencias.push('Vermifugação pendente');

    const pendenciasTexto = (req.body && req.body.pendencias_saude)
      ? req.body.pendencias_saude
      : (pendencias.length > 0 ? pendencias.join('; ') : null);

    db.prepare("UPDATE animais SET status = 'disponivel', pendencias_saude = ? WHERE id = ?").run(pendenciasTexto, petId);

    const updated = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    return res.status(200).json({
      mensagem: 'Animal disponibilizado para adoção responsável!',
      checklist: {
        castrado: Boolean(updated.castrado),
        vacinado: Boolean(updated.vacinado),
        vermifugado: Boolean(updated.vermifugado),
        pendencias_saude: updated.pendencias_saude
      },
      animal: formatPetRow(updated)
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao publicar animal para adoção.', codigo: 500 });
  }
});

// GET /api/pets/:id/prontuario - Linha do tempo clínica e de resgate unificada (Transparência Completa)
app.get('/api/pets/:id/prontuario', (req, res) => {
  try {
    const petId = Number(req.params.id);
    if (Number.isNaN(petId)) return res.status(400).json({ erro: 'ID do animal inválido.', codigo: 400 });

    const pet = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    if (!pet) return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });

    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    const user = token ? verifyToken(token) : null;

    const isManager = user && (user.perfil === 'admin' || user.id === pet.ong_id);
    const isTutor = user && Boolean(db.prepare("SELECT id FROM adocoes_matches WHERE animal_id = ? AND adotante_id = ? AND status = 'aprovado'").get(petId, user.id));

    let sql = 'SELECT p.*, u.nome as autor_nome, u.perfil as autor_perfil FROM prontuario_eventos p JOIN usuarios u ON p.autor_id = u.id WHERE p.animal_id = ?';
    if (!isManager && isTutor) {
      sql += " AND p.visibilidade IN ('publico', 'tutor')"; // eventos "interno" são só da gestão
    } else if (!isManager) {
      sql += " AND p.visibilidade = 'publico'";
    }
    sql += ' ORDER BY p.ocorrido_em DESC, p.id DESC';

    const events = db.prepare(sql).all(petId).map(e => ({
      id: e.id,
      tipo: e.tipo,
      titulo: e.titulo,
      descricao: e.descricao,
      dados: e.dados_json ? (function() { try { return JSON.parse(e.dados_json); } catch(_) { return e.dados_json; } })() : null,
      ocorrido_em: e.ocorrido_em,
      proxima_data: e.proxima_data,
      profissional: e.profissional,
      crmv: e.crmv,
      clinica: e.clinica,
      custo_centavos: (isManager) ? e.custo_centavos : undefined,
      visibilidade: e.visibilidade,
      retifica_id: e.retifica_id,
      hash_anterior: e.hash_anterior || null,
      hash_sha256: e.hash_sha256 || null,
      autor: { id: e.autor_id, nome: e.autor_nome, perfil: e.autor_perfil },
      criado_em: e.criado_em
    }));

    const custodias = db.prepare(`
      SELECT c.*, u.nome as responsavel_nome, u.perfil as responsavel_perfil
      FROM custodias c
      JOIN usuarios u ON c.responsavel_id = u.id
      WHERE c.animal_id = ?
      ORDER BY c.inicio ASC
    `).all(petId);

    const integridadeResumo = verifyProntuarioIntegrity(petId);

    return res.status(200).json({
      animal: {
        id: pet.id,
        nome: pet.nome,
        status: pet.status,
        foto_url: pet.foto_url,
        microchip: pet.microchip,
        castrado: Boolean(pet.castrado),
        vacinado: Boolean(pet.vacinado),
        vermifugado: Boolean(pet.vermifugado),
        peso_atual_kg: pet.peso_atual_kg ? Number(pet.peso_atual_kg) : null,
        pendencias_saude: pet.pendencias_saude
      },
      integridade: integridadeResumo,
      resumo_saude: calcularResumoSaude(events),
      total_eventos: events.length,
      eventos: events,
      custodias: custodias.map(c => ({
        id: c.id,
        tipo: c.tipo,
        responsavel: { id: c.responsavel_id, nome: c.responsavel_nome, perfil: c.responsavel_perfil },
        inicio: c.inicio,
        fim: c.fim,
        motivo_fim: c.motivo_fim
      }))
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao carregar prontuário do animal.', codigo: 500 });
  }
});

// GET /api/pets/:id/prontuario/integridade - Auditoria criptográfica da cadeia SHA-256 do prontuário
app.get('/api/pets/:id/prontuario/integridade', (req, res) => {
  try {
    const petId = Number(req.params.id);
    if (Number.isNaN(petId)) return res.status(400).json({ erro: 'ID do animal inválido.', codigo: 400 });

    const pet = db.prepare('SELECT id, nome FROM animais WHERE id = ?').get(petId);
    if (!pet) return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });

    const relatorio = verifyProntuarioIntegrity(petId);
    // Rota pública: só registra em auditoria quando há adulteração (evita inflar a tabela com consultas anônimas)
    if (!relatorio.integridade_integra) {
      recordAuditLog({
        evento: 'AUDITORIA_PRONTUARIO_ADULTERADO',
        categoria: 'INTEGRIDADE',
        ip_origem: req.ip || req.socket.remoteAddress,
        detalhes: { animal_id: petId, integra: false, adulterados: relatorio.eventos_adulterados.length }
      });
    }

    return res.status(200).json({
      animal_id: pet.id,
      animal_nome: pet.nome,
      ...relatorio,
      status_verificacao: relatorio.integridade_integra ? 'INTEGRO' : 'ADULTERADO'
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao auditar integridade do prontuário.', codigo: 500 });
  }
});

// POST /api/pets/:id/prontuario - Adiciona novo evento clínico / de cuidado (ONG, Protetor, Admin ou Tutor)
app.post('/api/pets/:id/prontuario', authenticateToken, (req, res) => {
  try {
    const petId = Number(req.params.id);
    if (Number.isNaN(petId)) return res.status(400).json({ erro: 'ID do animal inválido.', codigo: 400 });

    const pet = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    if (!pet) return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });

    const isManager = req.user.perfil === 'admin' || pet.ong_id === req.user.id;
    const isTutor = Boolean(db.prepare("SELECT id FROM adocoes_matches WHERE animal_id = ? AND adotante_id = ? AND status = 'aprovado'").get(petId, req.user.id));

    if (!isManager && !isTutor) {
      return res.status(403).json({
        erro: 'Acesso negado. Apenas os gestores responsáveis (ONG/Protetor) ou o Tutor oficial do animal podem adicionar eventos ao prontuário.',
        codigo: 403
      });
    }

    const body = req.body || {};
    const validTipos = [
      'resgate', 'triagem', 'consulta', 'exame', 'vacina',
      'vermifugo', 'castracao', 'cirurgia', 'internacao',
      'medicamento', 'peso', 'microchip', 'reabilitacao',
      'adocao', 'devolucao', 'obito', 'observacao'
    ];

    if (!body.tipo || !validTipos.includes(body.tipo)) {
      return res.status(400).json({ erro: `Tipo de evento inválido. Valores válidos: ${validTipos.join(', ')}.`, codigo: 400 });
    }

    if (!body.titulo || String(body.titulo).trim().length < 2) {
      return res.status(400).json({ erro: 'O campo "titulo" é obrigatório e deve ter no mínimo 2 caracteres.', codigo: 400 });
    }

    const ocorrido_em = body.ocorrido_em || new Date().toISOString().split('T')[0];
    const proxima_data = body.proxima_data || null;
    const profissional = body.profissional || null;
    const crmv = body.crmv || null;
    const clinica = body.clinica || null;
    const custo_centavos = Number.isInteger(body.custo_centavos) ? body.custo_centavos : 0;
    const visibilidade = ['publico', 'tutor', 'interno'].includes(body.visibilidade) ? body.visibilidade : 'publico';

    let dados_json = null;
    if (body.dados) {
      dados_json = typeof body.dados === 'object' ? JSON.stringify(body.dados) : String(body.dados);
    } else if (body.dados_json) {
      dados_json = typeof body.dados_json === 'object' ? JSON.stringify(body.dados_json) : String(body.dados_json);
    }

    const activeCustodia = db.prepare('SELECT id FROM custodias WHERE animal_id = ? AND fim IS NULL').get(petId);
    const custodiaId = activeCustodia ? activeCustodia.id : null;

    const { id: eventoId } = insertProntuarioEventoSeguro({
      animal_id: petId,
      custodia_id: custodiaId,
      autor_id: req.user.id,
      tipo: body.tipo,
      titulo: String(body.titulo).trim(),
      descricao: body.descricao ? String(body.descricao).trim() : null,
      dados_json,
      ocorrido_em,
      proxima_data,
      profissional,
      crmv,
      clinica,
      custo_centavos,
      visibilidade
    });

    // Efeitos colaterais clínicos em animais
    if (body.tipo === 'castracao') {
      db.prepare('UPDATE animais SET castrado = 1 WHERE id = ?').run(petId);
    } else if (body.tipo === 'vacina') {
      db.prepare('UPDATE animais SET vacinado = 1 WHERE id = ?').run(petId);
    } else if (body.tipo === 'vermifugo') {
      db.prepare('UPDATE animais SET vermifugado = 1 WHERE id = ?').run(petId);
    } else if (body.tipo === 'microchip') {
      const chipNo = (body.dados && (body.dados.numero_chip || body.dados.microchip)) || body.descricao;
      if (chipNo) db.prepare('UPDATE animais SET microchip = ? WHERE id = ?').run(String(chipNo), petId);
    } else if (body.tipo === 'peso') {
      const pesoVal = (body.dados && body.dados.peso_kg) || parseFloat(body.descricao);
      if (pesoVal && !isNaN(pesoVal)) {
        db.prepare('UPDATE animais SET peso_atual_kg = ? WHERE id = ?').run(Number(pesoVal), petId);
      }
    }

    // Se o autor for o tutor e for vacina ou peso, confere marcos automáticos se ainda não tiver
    if (isTutor) {
      if (body.tipo === 'vacina') {
        const hasMarco = db.prepare("SELECT id FROM marcos_tutor WHERE tutor_id = ? AND animal_id = ? AND tipo = 'primeira_vacina'").get(req.user.id, petId);
        if (!hasMarco) {
          db.prepare(`
            INSERT INTO marcos_tutor (tutor_id, animal_id, tipo, titulo, descricao, icone)
            VALUES (?, ?, 'primeira_vacina', 'Imunização garantida', 'Registrou vacina pós-adoção mantendo seu companheiro protegido.', '🛡️')
          `).run(req.user.id, petId);
        }
      } else if (body.tipo === 'peso') {
        const hasMarco = db.prepare("SELECT id FROM marcos_tutor WHERE tutor_id = ? AND animal_id = ? AND tipo = 'peso_ideal'").get(req.user.id, petId);
        if (!hasMarco) {
          db.prepare(`
            INSERT INTO marcos_tutor (tutor_id, animal_id, tipo, titulo, descricao, icone)
            VALUES (?, ?, 'peso_ideal', 'Curva de crescimento saudável', 'Acompanhando o peso e nutrição do pet regularmente no app.', '🏆')
          `).run(req.user.id, petId);
        }
      }
    }

    const created = db.prepare('SELECT * FROM prontuario_eventos WHERE id = ?').get(eventoId);
    return res.status(201).json({
      mensagem: 'Evento clínico adicionado com sucesso ao prontuário!',
      evento: created
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro interno ao adicionar evento de prontuário.', codigo: 500 });
  }
});

// POST /api/pets/:id/prontuario/:eventoId/retificar - Retificação append-only auditável
app.post('/api/pets/:id/prontuario/:eventoId/retificar', authenticateToken, (req, res) => {
  try {
    const petId = Number(req.params.id);
    const eventoId = Number(req.params.eventoId);
    const original = db.prepare('SELECT * FROM prontuario_eventos WHERE id = ? AND animal_id = ?').get(eventoId, petId);
    if (!original) return res.status(404).json({ erro: 'Evento clínico original não encontrado.', codigo: 404 });

    const pet = db.prepare('SELECT * FROM animais WHERE id = ?').get(petId);
    const isManager = req.user.perfil === 'admin' || (pet && pet.ong_id === req.user.id);
    const isAuthor = original.autor_id === req.user.id;
    if (!isManager && !isAuthor) {
      return res.status(403).json({ erro: 'Acesso negado. Apenas o autor do registro ou gestor responsável pode retificar.', codigo: 403 });
    }

    const { motivo_retificacao, titulo, descricao, dados } = req.body || {};
    if (!motivo_retificacao) {
      return res.status(400).json({ erro: 'O campo "motivo_retificacao" é obrigatório para registrar a retificação auditável.', codigo: 400 });
    }

    const { id: retId, hash_sha256: retHash } = insertProntuarioEventoSeguro({
      animal_id: petId,
      custodia_id: original.custodia_id,
      autor_id: req.user.id,
      tipo: original.tipo,
      titulo: titulo ? `[RETIFICAÇÃO] ${titulo}` : `[RETIFICAÇÃO] ${original.titulo}`,
      descricao: descricao ? `${descricao} (Motivo: ${motivo_retificacao})` : `${original.descricao} (Retificado: ${motivo_retificacao})`,
      dados_json: dados ? JSON.stringify(dados) : original.dados_json,
      ocorrido_em: new Date().toISOString().split('T')[0],
      profissional: original.profissional,
      crmv: original.crmv,
      clinica: original.clinica,
      custo_centavos: original.custo_centavos,
      visibilidade: original.visibilidade,
      retifica_id: eventoId
    });

    return res.status(201).json({
      mensagem: 'Retificação registrada como novo evento auditado com sucesso!',
      evento_retificador_id: retId,
      evento_original_id: eventoId,
      hash_sha256: retHash
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao processar retificação.', codigo: 500 });
  }
});

// GET /api/pets/:id/agenda - Agenda de vacinas, retornos e cuidados preventivos do animal
app.get('/api/pets/:id/agenda', (req, res) => {
  try {
    const petId = Number(req.params.id);
    const pet = db.prepare('SELECT id, nome, especie, foto_url FROM animais WHERE id = ?').get(petId);
    if (!pet) return res.status(404).json({ erro: 'Animal não encontrado.', codigo: 404 });

    const hoje = new Date().toISOString().split('T')[0];
    const itens = db.prepare(`
      SELECT id, tipo, titulo, proxima_data, profissional, clinica
      FROM prontuario_eventos
      WHERE animal_id = ? AND proxima_data IS NOT NULL AND proxima_data >= ?
      ORDER BY proxima_data ASC
    `).all(petId, hoje);

    return res.status(200).json({
      animal: pet,
      total_pendentes: itens.length,
      agenda: itens.map(i => ({
        id: i.id,
        tipo: i.tipo,
        titulo: i.titulo,
        data_prevista: i.proxima_data,
        profissional: i.profissional,
        clinica: i.clinica
      }))
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao consultar agenda do animal.', codigo: 500 });
  }
});

// GET /api/meus-pets - Portal do Tutor: Animais adotados com RG Pet, curva de crescimento e saúde
app.get('/api/meus-pets', authenticateToken, (req, res) => {
  try {
    const matchesAprovados = db.prepare(`
      SELECT m.id as match_id, m.animal_id, m.termo_assinado_em, m.data_match, a.*
      FROM adocoes_matches m
      JOIN animais a ON m.animal_id = a.id
      WHERE m.adotante_id = ? AND m.status = 'aprovado'
      ORDER BY m.id DESC
    `).all(req.user.id);

    const meusPets = matchesAprovados.map(p => {
      const hoje = new Date().toISOString().split('T')[0];
      const proxVacina = db.prepare(`
        SELECT titulo, proxima_data
        FROM prontuario_eventos
        WHERE animal_id = ? AND tipo = 'vacina' AND proxima_data >= ?
        ORDER BY proxima_data ASC
        LIMIT 1
      `).get(p.animal_id, hoje);

      const marcos = db.prepare(`
        SELECT id, tipo, titulo, descricao, icone, conquistado_em
        FROM marcos_tutor
        WHERE tutor_id = ? AND animal_id = ?
        ORDER BY id ASC
      `).all(req.user.id, p.animal_id);

      const indicacao = db.prepare('SELECT codigo FROM indicacoes_adocao WHERE tutor_id = ? LIMIT 1').get(req.user.id);

      // Próximos cuidados (vacinas, retornos) para a tela inicial do tutor
      const agenda = db.prepare(`
        SELECT id, tipo, titulo, proxima_data
        FROM prontuario_eventos
        WHERE animal_id = ? AND proxima_data IS NOT NULL AND proxima_data >= ?
        ORDER BY proxima_data ASC
        LIMIT 5
      `).all(p.animal_id, hoje).map(a => ({
        id: a.id,
        tipo: a.tipo,
        titulo: a.titulo,
        data_prevista: a.proxima_data,
        dias_restantes: Math.round((new Date(`${a.proxima_data}T00:00:00Z`) - new Date(`${hoje}T00:00:00Z`)) / 86400000)
      }));

      const eventosVisiveis = db.prepare(
        "SELECT id, tipo, titulo, dados_json, ocorrido_em, proxima_data FROM prontuario_eventos WHERE animal_id = ? AND visibilidade IN ('publico', 'tutor')"
      ).all(p.animal_id);
      const saude = calcularResumoSaude(eventosVisiveis, hoje);

      const dataInicio = p.termo_assinado_em ? new Date(p.termo_assinado_em) : new Date(p.criado_em);
      const diasJuntos = Math.max(1, Math.floor((Date.now() - dataInicio.getTime()) / (1000 * 60 * 60 * 24)));

      return {
        id: p.animal_id,
        nome: p.nome,
        especie: p.especie,
        raca: p.raca,
        idade: p.idade,
        porte: p.porte,
        sexo: p.sexo,
        foto_url: p.foto_url,
        status: p.status,
        peso_atual_kg: p.peso_atual_kg ? Number(p.peso_atual_kg) : null,
        castrado: Boolean(p.castrado),
        vacinado: Boolean(p.vacinado),
        microchip: p.microchip,
        dias_juntos: diasJuntos,
        match_id: p.match_id,
        ong_nome: p.ong_nome,
        agenda,
        rg_pet: {
          numero_registro: `RN-${String(p.animal_id).padStart(5, '0')}-${new Date().getFullYear()}`,
          microchip: p.microchip || 'Não microchipado',
          tutor_nome: req.user.nome,
          tutor_cpf: req.user.cpf || 'Protegido (LGPD)',
          emissao: p.termo_assinado_em || p.criado_em,
          orgao_emissor: 'Registro Digital Patinhas RN'
        },
        proxima_vacina: proxVacina ? { nome: proxVacina.titulo, data: proxVacina.proxima_data } : null,
        saude,
        marcos: marcos,
        codigo_indicacao: indicacao ? indicacao.codigo : null
      };
    });

    return res.status(200).json(meusPets);
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao consultar pets do tutor.', codigo: 500 });
  }
});

// POST /api/meus-pets/:id/acompanhamento - Atualização simples e vitalícia pelo Tutor (peso, vacina, consulta)
app.post('/api/meus-pets/:id/acompanhamento', authenticateToken, (req, res) => {
  try {
    const petId = Number(req.params.id);
    const isTutor = Boolean(db.prepare("SELECT id FROM adocoes_matches WHERE animal_id = ? AND adotante_id = ? AND status = 'aprovado'").get(petId, req.user.id));
    if (!isTutor && req.user.perfil !== 'admin') {
      return res.status(403).json({ erro: 'Acesso negado. Apenas o tutor adotante oficial pode registrar acompanhamento nesta rota.', codigo: 403 });
    }

    const { tipo, peso_kg, vacina_nome, vermifugo_nome, motivo, data, proxima_dose, veterinario, clinica, observacao } = req.body || {};
    const dataEvento = data || new Date().toISOString().split('T')[0];

    if (!isValidIsoDate(dataEvento)) {
      return res.status(400).json({ erro: 'O campo "data" deve estar no formato AAAA-MM-DD.', codigo: 400 });
    }
    if (proxima_dose && !isValidIsoDate(proxima_dose)) {
      return res.status(400).json({ erro: 'O campo "proxima_dose" deve estar no formato AAAA-MM-DD.', codigo: 400 });
    }
    if (tipo === 'peso' || (peso_kg !== undefined && peso_kg !== null && peso_kg !== '')) {
      const pesoNum = Number(peso_kg);
      if (!Number.isFinite(pesoNum) || pesoNum <= 0 || pesoNum > 200) {
        return res.status(400).json({ erro: 'Informe um "peso_kg" numérico entre 0 e 200.', codigo: 400 });
      }
    }

    const activeCustodia = db.prepare('SELECT id FROM custodias WHERE animal_id = ? AND fim IS NULL').get(petId);
    const custodiaId = activeCustodia ? activeCustodia.id : null;

    let titulo = 'Atualização de Rotina';
    let tipoEvento = 'observacao';
    let dadosJson = {};

    if (tipo === 'peso' || peso_kg) {
      tipoEvento = 'peso';
      titulo = `Registro de Peso: ${peso_kg} kg`;
      dadosJson = { peso_kg: Number(peso_kg) };
      db.prepare('UPDATE animais SET peso_atual_kg = ? WHERE id = ?').run(Number(peso_kg), petId);

      const hasMarco = db.prepare("SELECT id FROM marcos_tutor WHERE tutor_id = ? AND animal_id = ? AND tipo = 'peso_ideal'").get(req.user.id, petId);
      if (!hasMarco) {
        db.prepare(`
          INSERT INTO marcos_tutor (tutor_id, animal_id, tipo, titulo, descricao, icone)
          VALUES (?, ?, 'peso_ideal', 'Curva de crescimento saudável', 'Acompanhando o peso e nutrição do pet regularmente no app.', '🏆')
        `).run(req.user.id, petId);
      }
    } else if (tipo === 'vacina' || vacina_nome) {
      tipoEvento = 'vacina';
      titulo = vacina_nome ? `Vacina: ${vacina_nome}` : 'Vacina Aplicada';
      dadosJson = { vacina: vacina_nome, proxima_dose };
      db.prepare('UPDATE animais SET vacinado = 1 WHERE id = ?').run(petId);

      const hasMarco = db.prepare("SELECT id FROM marcos_tutor WHERE tutor_id = ? AND animal_id = ? AND tipo = 'primeira_vacina'").get(req.user.id, petId);
      if (!hasMarco) {
        db.prepare(`
          INSERT INTO marcos_tutor (tutor_id, animal_id, tipo, titulo, descricao, icone)
          VALUES (?, ?, 'primeira_vacina', 'Imunização garantida', 'Registrou vacina pós-adoção mantendo seu companheiro protegido.', '🛡️')
        `).run(req.user.id, petId);
      }
    } else if (tipo === 'vermifugo' || vermifugo_nome) {
      tipoEvento = 'vermifugo';
      const nomeVermifugo = vermifugo_nome ? String(vermifugo_nome).trim().slice(0, 80) : '';
      titulo = nomeVermifugo ? `Vermífugo: ${nomeVermifugo}` : 'Vermífugo administrado';
      dadosJson = { vermifugo: nomeVermifugo || null, proxima_dose };
      db.prepare('UPDATE animais SET vermifugado = 1 WHERE id = ?').run(petId);
    } else if (tipo === 'consulta') {
      tipoEvento = 'consulta';
      const motivoConsulta = motivo ? String(motivo).trim().slice(0, 80) : '';
      titulo = motivoConsulta ? `Consulta: ${motivoConsulta}` : 'Consulta Veterinária de Rotina';
      dadosJson = { veterinario, clinica, motivo: motivoConsulta || null, retorno: proxima_dose };
    }

    const { id: acompId, hash_sha256: acompHash } = insertProntuarioEventoSeguro({
      animal_id: petId,
      custodia_id: custodiaId,
      autor_id: req.user.id,
      tipo: tipoEvento,
      titulo,
      descricao: observacao || `Acompanhamento pós-adoção registrado pelo tutor ${req.user.nome}`,
      dados_json: JSON.stringify(dadosJson),
      ocorrido_em: dataEvento,
      proxima_data: proxima_dose || null,
      profissional: veterinario || null,
      clinica: clinica || null,
      visibilidade: 'publico'
    });

    return res.status(201).json({
      mensagem: 'Acompanhamento registrado com sucesso!',
      evento_id: acompId,
      hash_sha256: acompHash
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao registrar acompanhamento.', codigo: 500 });
  }
});

// GET /api/tutor/marcos - Lista marcos e conquistas do tutor
app.get('/api/tutor/marcos', authenticateToken, (req, res) => {
  try {
    const marcos = db.prepare(`
      SELECT m.*, a.nome as animal_nome, a.foto_url as animal_foto
      FROM marcos_tutor m
      JOIN animais a ON m.animal_id = a.id
      WHERE m.tutor_id = ?
      ORDER BY m.id DESC
    `).all(req.user.id);

    return res.status(200).json({
      total_conquistas: marcos.length,
      marcos: marcos
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao listar conquistas.', codigo: 500 });
  }
});

// GET /api/tutor/indicacao - Programa "Indique um Amigo"
app.get('/api/tutor/indicacao', authenticateToken, (req, res) => {
  try {
    let indicacao = db.prepare('SELECT * FROM indicacoes_adocao WHERE tutor_id = ? LIMIT 1').get(req.user.id);
    if (!indicacao) {
      db.prepare("INSERT INTO indicacoes_adocao (tutor_id, codigo, status) VALUES (?, ?, 'gerado')").run(req.user.id, gerarCodigoIndicacao(req.user.id));
      indicacao = db.prepare('SELECT * FROM indicacoes_adocao WHERE tutor_id = ? LIMIT 1').get(req.user.id);
    }

    return res.status(200).json({
      codigo: indicacao.codigo,
      link_compartilhamento: `https://lucasaprigiodev.github.io/projeto-integrador-patinhas/?ref=${indicacao.codigo}`,
      mensagem_pronta: `Oi! Adotei meu pet com todo amor e acompanhamento de saúde no App Patinhas. Use meu código de indicação ${indicacao.codigo} para encontrar seu novo melhor amigo: https://lucasaprigiodev.github.io/projeto-integrador-patinhas/?ref=${indicacao.codigo} 🐾❤️`,
      status: indicacao.status
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao consultar código de indicação.', codigo: 500 });
  }
});

// ============================================================================
// 5.1 LOGS DE AUDITORIA FORENSE DE SEGURANÇA (Etapa 4)
// ============================================================================
// GET /api/security/audit-logs - Lista eventos de segurança (Exclusivo ONG / Admin)
app.get('/api/security/audit-logs', authenticateToken, requireRole('ong', 'admin'), (req, res) => {
  try {
    const logs = db.prepare('SELECT id, evento, categoria, usuario_id, email_referencia, ip_origem, detalhes, hash_sha256, criado_em FROM audit_logs ORDER BY id DESC LIMIT 100').all();
    return res.status(200).json({
      total: logs.length,
      logs
    });
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao consultar logs de auditoria.', codigo: 500 });
  }
});

// ============================================================================
// 6. PONTE DE SINCRONIZAÇÃO DE ESTADO COMPLETO (/api/state) PROTEGIDA (BOLA Fix)
// ============================================================================
function buildFullStatePayload(reqUser = null) {
  const petRows = db.prepare('SELECT * FROM animais ORDER BY id ASC').all();
  let matchRows = [];
  if (reqUser && reqUser.perfil === 'admin') {
    matchRows = db.prepare('SELECT * FROM adocoes_matches ORDER BY id ASC').all();
  } else if (reqUser && (reqUser.perfil === 'ong' || reqUser.perfil === 'protetor')) {
    matchRows = db.prepare(`
      SELECT m.* FROM adocoes_matches m
      JOIN animais a ON m.animal_id = a.id
      WHERE m.adotante_id = ? OR a.ong_id = ?
      ORDER BY m.id ASC
    `).all(reqUser.id, reqUser.id);
  } else if (reqUser) {
    matchRows = db.prepare('SELECT * FROM adocoes_matches WHERE adotante_id = ? ORDER BY criado_em ASC, id ASC').all(reqUser.id);
  }
  const formattedMatches = matchRows.map(formatMatchRow);
  const flatChats = [];
  for (const m of formattedMatches) {
    for (const msg of (m.messages || [])) {
      flatChats.push({
        id: msg.id,
        matchId: String(m.id),
        sender: msg.sender,
        text: msg.text,
        isTermo: Boolean(msg.isTermo),
        petId: m.petId,
        petName: m.petName,
        petImg: m.petImg,
        time: msg.time
      });
    }
  }
  return {
    pets: petRows.map(formatPetRow),
    matches: formattedMatches,
    chats: flatChats
  };
}

// GET /api/state - Requer autenticação e aplica isolamento de dados por usuário (BOLA/LGPD)
app.get('/api/state', authenticateToken, (req, res) => {
  try {
    return res.status(200).json(buildFullStatePayload(req.user));
  } catch (err) {
    return res.status(500).json({ erro: 'Erro ao carregar estado do banco.' });
  }
});

// PUT /api/state - DESCONTINUADA (410 Gone)
// A antiga sincronização em massa apagava animais/processos de todas as ONGs, burlava a máquina de
// estados e o prontuário append-only. Toda escrita agora passa pelas rotas dedicadas.
app.put('/api/state', authenticateToken, (req, res) => {
  return res.status(410).json({
    erro: 'Rota descontinuada. Use as rotas dedicadas: /api/pets, /api/resgates, /api/matches/{id}/enviar-termo, /api/matches/{id}/assinar-termo, /api/matches/{id}/status e /api/matches/{id}/messages.',
    codigo: 410
  });
});

// ============================================================================
// 6. DOCUMENTAÇÃO OPENAPI 3.0 (SWAGGER UI)
// ============================================================================
const OPENAPI_PATH = path.resolve(__dirname, 'openapi.json');

app.get('/api/openapi.json', (req, res) => {
  try {
    const raw = fs.readFileSync(OPENAPI_PATH, 'utf-8');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(raw);
  } catch (err) {
    res.status(500).json({ erro: 'Arquivo OpenAPI não encontrado.' });
  }
});

app.get('/api-docs', (req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>API Patinhas - Documentação OpenAPI 3.0 (Swagger)</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.11.0/swagger-ui.css" />
  <style>
    body { margin: 0; background: #fafafa; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .topbar-custom { background: linear-gradient(135deg, #EA580C, #FB923C); color: #fff; padding: 16px 24px; display: flex; align-items: center; justify-content: space-between; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
    .topbar-custom h1 { margin: 0; font-size: 20px; font-weight: 800; letter-spacing: -0.3px; }
    .topbar-custom span { font-size: 13px; background: rgba(255,255,255,0.2); padding: 6px 12px; border-radius: 999px; font-weight: 600; }
    .swagger-ui .topbar { display: none; }
  </style>
</head>
<body>
  <div class="topbar-custom">
    <h1>🐾 Projeto Integrador Patinhas — Documentação OpenAPI 3.0 (Swagger)</h1>
    <span>IFRN Campus Natal Zona Leste • Arquitetura Distribuída REST + SQLite</span>
  </div>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5.11.0/swagger-ui-bundle.js"></script>
  <script>
    window.onload = () => {
      window.ui = SwaggerUIBundle({
        url: '/api/openapi.json',
        dom_id: '#swagger-ui',
        deepLinking: true,
        persistAuthorization: true,
        presets: [SwaggerUIBundle.presets.apis]
      });
    };
  </script>
</body>
</html>`);
});

// Handler 404 em formato JSON para endpoints de API não encontrados
app.use('/api', (req, res) => {
  res.status(404).json({
    erro: `Recurso de API '${req.method} ${req.originalUrl}' não encontrado.`,
    codigo: 404
  });
});

// Serve os arquivos estáticos do aplicativo/painel web (pasta ../www)
const WWW_PATH = path.join(__dirname, '..', 'www');
if (fs.existsSync(WWW_PATH)) {
  app.use(express.static(WWW_PATH));
}

const PORT = process.env.PORT || 3000;
const SSL_KEY_PATH = process.env.SSL_KEY_PATH || path.join(__dirname, 'certs', 'server.key');
const SSL_CERT_PATH = process.env.SSL_CERT_PATH || path.join(__dirname, 'certs', 'server.cert');

if (require.main === module) {
  const hasCerts = fs.existsSync(SSL_KEY_PATH) && fs.existsSync(SSL_CERT_PATH);
  if (process.env.USE_HTTPS === 'true' && hasCerts) {
    const tlsOptions = {
      key: fs.readFileSync(SSL_KEY_PATH),
      cert: fs.readFileSync(SSL_CERT_PATH),
      minVersion: 'TLSv1.2'
    };
    https.createServer(tlsOptions, app).listen(PORT, () => {
      console.log('====================================================================');
      console.log(`🔒 Servidor HTTPS/TLS REST API Patinhas em: https://localhost:${PORT}`);
      console.log(`📄 Documentação OpenAPI (Swagger UI):      https://localhost:${PORT}/api-docs`);
      console.log(`🗄️  Banco de Dados Relacional SQLite:       ${DB_PATH}`);
      console.log('====================================================================');
    });
  } else {
    app.listen(PORT, () => {
      console.log('====================================================================');
      console.log(`🐾 Servidor REST API Patinhas rodando em: http://localhost:${PORT}`);
      console.log(`📄 Documentação OpenAPI (Swagger UI):     http://localhost:${PORT}/api-docs`);
      console.log(`🗄️  Banco de Dados Relacional SQLite:      ${DB_PATH}`);
      console.log('====================================================================');
    });
  }
}

module.exports = app;
module.exports.calcularResumoSaudeParaTeste = calcularResumoSaude;
