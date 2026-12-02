// ============================================================================
// db.js - Módulo Reutilizável de Comunicação HTTP/REST, Cache SWR e Alta Performance
// Projeto Integrador Patinhas (IFRN) — Etapa 3 & Revisão Completa
// ============================================================================

// Resolve o endereço da API REST nesta ordem:
// 1) endereço salvo pelo usuário (botão "Servidor da API" na tela de login ou ?api=... na URL);
// 2) app nativo Capacitor (Android usa a origem https://localhost do próprio WebView, então a API
//    nunca está na mesma origem): emulador Android -> http://10.0.2.2:3000/api;
// 3) página servida pelo próprio backend (mesma origem); no GitHub Pages, http://localhost:3000/api.
const API_URL_STORAGE_KEY = 'patinhas_api_url';

function normalizeApiUrl(url) {
  if (!url) return '';
  let u = String(url).trim().replace(/\/+$/, '');
  if (!/^https?:\/\//i.test(u)) return '';
  if (!/\/api$/i.test(u)) u += '/api';
  return u;
}

const API_BASE_URL = (() => {
  if (typeof window === 'undefined' || !window.location) return 'http://localhost:3000/api';
  try {
    const fromQuery = normalizeApiUrl(new URLSearchParams(window.location.search).get('api'));
    if (fromQuery) localStorage.setItem(API_URL_STORAGE_KEY, fromQuery);
    const saved = normalizeApiUrl(localStorage.getItem(API_URL_STORAGE_KEY));
    if (saved) return saved;
  } catch (_) {}

  const isNative = Boolean(window.Capacitor && typeof window.Capacitor.isNativePlatform === 'function' && window.Capacitor.isNativePlatform())
    || window.location.protocol === 'capacitor:' || window.location.protocol === 'file:';
  if (isNative) {
    return 'http://10.0.2.2:3000/api';
  }
  const { protocol, hostname, origin } = window.location;
  // GitHub Pages só hospeda o front: a API fica no backend local
  if (protocol.startsWith('http') && hostname && !hostname.endsWith('github.io')) {
    return `${origin}/api`;
  }
  return 'http://localhost:3000/api';
})();

// Permite apontar o app para outro servidor (ex.: http://192.168.0.10:3000 num celular real na mesma rede)
function configurarServidorApi() {
  if (typeof window === 'undefined') return;
  const atual = API_BASE_URL;
  const valor = window.prompt('Endereço do servidor da API Patinhas (ex.: http://192.168.0.10:3000). Deixe vazio para usar o padrão.', atual);
  if (valor === null) return;
  try {
    const normalizado = normalizeApiUrl(valor);
    if (normalizado) localStorage.setItem(API_URL_STORAGE_KEY, normalizado);
    else localStorage.removeItem(API_URL_STORAGE_KEY);
  } catch (_) {}
  window.location.reload();
}
if (typeof window !== 'undefined') {
  window.configurarServidorApi = configurarServidorApi;
}

let _memoryDbCache = null;
let _lastFetchTimestamp = 0;
const CACHE_FRESHNESS_MS = 1800; // Cache ultra-rápido de 1.8s para navegação a 60fps

function invalidateDbCache() {
  _memoryDbCache = null;
  _lastFetchTimestamp = 0;
  try {
    localStorage.removeItem('cached_db');
  } catch (_) {}
}
if (typeof window !== 'undefined') {
  window.invalidateDbCache = invalidateDbCache;
}

// Função utilitária de sanitização HTML contra ataques XSS (OWASP XSS Prevention)
function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
if (typeof window !== 'undefined') {
  window.escapeHtml = escapeHtml;
}

// Base de dados rica padrão (Fallback instantâneo caso offline)
const DEFAULT_SEED_DB = {
  pets: [
    { id: 1, name: "Buddy", nome: "Buddy", species: "Cachorro", especie: "Cachorro", breed: "Golden Retriever", raca: "Golden Retriever", age: "2 anos", idade: "2 anos", size: "Grande", porte: "Grande", gender: "Macho", sexo: "Macho", dist: "3km • Tirol", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 98, img: "https://images.unsplash.com/photo-1543466835-00a7907e9de1?w=800&q=80", about: "O Buddy foi resgatado e é extremamente dócil, vacinado (V10 + Antirrábica), castrado e microchipado. Adora brincar com bolinhas e convive muito bem com crianças e outros pets." },
    { id: 2, name: "Luna", nome: "Luna", species: "Cachorro", especie: "Cachorro", breed: "SRD (Caramelo)", raca: "SRD (Caramelo)", age: "1 ano", idade: "1 ano", size: "Médio", porte: "Médio", gender: "Fêmea", sexo: "Fêmea", dist: "2km • Ponta Negra", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 96, img: "https://images.unsplash.com/photo-1587300003388-59208cc962cb?w=800&q=80", about: "Luna é uma cachorrinha carinhosa, alegre e já está 100% vacinada, castrada e vermifugada. Passeia super bem na guia e procura uma família amorosa em Natal/RN." },
    { id: 3, name: "Nala", nome: "Nala", species: "Gato", especie: "Gato", breed: "Tigrada SRD", raca: "Tigrada SRD", age: "8 meses", idade: "8 meses", size: "Pequeno", porte: "Pequeno", gender: "Fêmea", sexo: "Fêmea", dist: "1.5km • Lagoa Nova", ong: "Gatil Amor Felino RN", status: "disponivel", matchScore: 95, img: "https://images.unsplash.com/photo-1514888286974-6c03e2ca1dba?w=800&q=80", about: "Nala é uma gatinha jovem, super ronronante, testada FIV/FeLV negativo, castrada e acostumada a usar caixinha de areia. Ideal para apartamentos telados." },
    { id: 4, name: "Thor", nome: "Thor", species: "Cachorro", especie: "Cachorro", breed: "Pastor Alemão", raca: "Pastor Alemão", age: "3 anos", idade: "3 anos", size: "Grande", porte: "Grande", gender: "Macho", sexo: "Macho", dist: "5km • Capim Macio", ong: "ONG Patinhas Natal", status: "em_processo", matchScore: 94, img: "https://images.unsplash.com/photo-1561037404-61cd46aa615b?w=800&q=80", about: "Thor é leal, inteligente, obediente e muito carinhoso com a família. Vacinado, castrado e vermifugado. Ideal para casas com quintal murado." },
    { id: 5, name: "Bella", nome: "Bella", species: "Cachorro", especie: "Cachorro", breed: "Poodle Toy", raca: "Poodle Toy", age: "2 anos", idade: "2 anos", size: "Pequeno", porte: "Pequeno", gender: "Fêmea", sexo: "Fêmea", dist: "2.5km • Petrópolis", ong: "ONG Patinhas Natal", status: "em_processo", matchScore: 97, img: "https://images.unsplash.com/photo-1516371535707-512a1e83bb9a?w=800&q=80", about: "Bella é super companheira, silenciosa, hipoalergênica e adora colo. Ótima opção para apartamentos e famílias tranquilas." },
    { id: 6, name: "Zeus", nome: "Zeus", species: "Cachorro", especie: "Cachorro", breed: "Husky Siberiano", raca: "Husky Siberiano", age: "2 anos", idade: "2 anos", size: "Grande", porte: "Grande", gender: "Macho", sexo: "Macho", dist: "6km • Candelária", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 92, img: "https://images.unsplash.com/photo-1605568427561-40dd23c2acea?w=800&q=80", about: "Zeus é brincalhão, cheio de energia e muito sociável com outros cães. Já está castrado, vacinado e microchipado." },
    { id: 7, name: "Max", nome: "Max", species: "Cachorro", especie: "Cachorro", breed: "Beagle", raca: "Beagle", age: "1 ano", idade: "1 ano", size: "Médio", porte: "Médio", gender: "Macho", sexo: "Macho", dist: "4km • Alecrim", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 93, img: "https://images.unsplash.com/photo-1505628346881-b72b27e84530?w=800&q=80", about: "Max é um cãozinho curioso, alegre e super dócil com crianças. Vacinação e vermifugação rigorosamente em dia." },
    { id: 8, name: "Nina", nome: "Nina", species: "Gato", especie: "Gato", breed: "Persa Mix", raca: "Persa Mix", age: "2 anos", idade: "2 anos", size: "Pequeno", porte: "Pequeno", gender: "Fêmea", sexo: "Fêmea", dist: "3km • Cidade Jardim", ong: "Gatil Amor Felino RN", status: "disponivel", matchScore: 95, img: "https://images.unsplash.com/photo-1513360371669-4adf3dd7dff8?w=800&q=80", about: "Nina é extremamente calma, dócil, castrada e adora cochilar no sofá. Negativa para FIV/FeLV e pronta para adoção responsável." },
    { id: 9, name: "Rocky", nome: "Rocky", species: "Cachorro", especie: "Cachorro", breed: "Bulldog Francês", raca: "Bulldog Francês", age: "3 anos", idade: "3 anos", size: "Pequeno", porte: "Pequeno", gender: "Macho", sexo: "Macho", dist: "2km • Tirol", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 96, img: "https://images.unsplash.com/photo-1583511655857-d19b40a7a54e?w=800&q=80", about: "Rocky foi resgatado de abandono, é super tranquilo, adora companhia humana e se adapta perfeitamente a apartamentos." },
    { id: 10, name: "Mia", nome: "Mia", species: "Gato", especie: "Gato", breed: "Siamês", raca: "Siamês", age: "3 anos", idade: "3 anos", size: "Pequeno", porte: "Pequeno", gender: "Fêmea", sexo: "Fêmea", dist: "4km • Nova Descoberta", ong: "Gatil Amor Felino RN", status: "adotado", matchScore: 99, img: "https://images.unsplash.com/photo-1592194996308-7b43878e84a6?w=800&q=80", about: "Mia é uma gatinha carinhosa, castrada e vacinada, que já encontrou seu novo lar definitivo através do projeto Patinhas." },
    { id: 11, name: "Pipoca", nome: "Pipoca", species: "Cachorro", especie: "Cachorro", breed: "Spitz Alemão", raca: "Spitz Alemão", age: "1 ano", idade: "1 ano", size: "Pequeno", porte: "Pequeno", gender: "Fêmea", sexo: "Fêmea", dist: "1km • Ponta Negra", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 97, img: "https://images.unsplash.com/photo-1583337130417-3346a1be7dee?w=800&q=80", about: "Pipoca é pequenina, animada e muito dócil. Ideal para companhia em apartamentos. Vacinada e castrada." },
    { id: 12, name: "Bob", nome: "Bob", species: "Cachorro", especie: "Cachorro", breed: "Labrador Retriever", raca: "Labrador Retriever", age: "2 anos", idade: "2 anos", size: "Grande", porte: "Grande", gender: "Macho", sexo: "Macho", dist: "3.5km • Capim Macio", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 94, img: "https://images.unsplash.com/photo-1552053831-71594a27632d?w=800&q=80", about: "Bob é amigável, adora nadar e passear ao ar livre. Ótimo com crianças e famílias ativas." },
    { id: 13, name: "Simba", nome: "Simba", species: "Gato", especie: "Gato", breed: "Amarelo SRD", raca: "Amarelo SRD", age: "1 ano", idade: "1 ano", size: "Pequeno", porte: "Pequeno", gender: "Macho", sexo: "Macho", dist: "2km • Tirol", ong: "Gatil Amor Felino RN", status: "disponivel", matchScore: 95, img: "https://images.unsplash.com/photo-1574158622682-e40e69881006?w=800&q=80", about: "Simba é brincalhão, adora arranhadores e brinquedos com penas. Castrado e testado negativo para FIV/FeLV." },
    { id: 14, name: "Mel", nome: "Mel", species: "Cachorro", especie: "Cachorro", breed: "Cocker Spaniel", raca: "Cocker Spaniel", age: "3 anos", idade: "3 anos", size: "Médio", porte: "Médio", gender: "Fêmea", sexo: "Fêmea", dist: "4km • Lagoa Nova", ong: "ONG Patinhas Natal", status: "disponivel", matchScore: 93, img: "https://images.unsplash.com/photo-1537151625747-768eb6cf92b2?w=800&q=80", about: "Mel tem pelagem linda e sedosa, temperamento muito tranquilo e adora carinho nas orelhas." },
    { id: 15, name: "Chico", nome: "Chico", species: "Cachorro", especie: "Cachorro", breed: "SRD Vira-lata", raca: "SRD Vira-lata", age: "2 anos", idade: "2 anos", size: "Médio", porte: "Médio", gender: "Macho", sexo: "Macho", dist: "2.8km • Petrópolis", ong: "ONG Patinhas Natal", status: "em_processo", matchScore: 96, img: "https://images.unsplash.com/photo-1534361960057-19889db9621e?w=800&q=80", about: "Chico é o legítimo vira-lata companheiro, esperto, resistente e muito afetuoso com quem cuida dele." }
  ],
  matches: [],
  chats: []
};

// Pré-carregamento assíncrono de imagens em background para evitar engasgos visuais
const _preloadedUrls = new Set();
function preloadPetImages(pets) {
  if (typeof Image === 'undefined' || !Array.isArray(pets)) return;
  pets.slice(0, 6).forEach(p => {
    const url = p && (p.img || p.foto_url);
    if (url && !_preloadedUrls.has(url)) {
      _preloadedUrls.add(url);
      const img = new Image();
      img.src = url;
    }
  });
}

// ============================================================================
// GERENCIAMENTO DE SESSÃO E TOKEN JWT NO CLIENTE
// ============================================================================
function getAuthToken() {
  try { return localStorage.getItem('patinhas_jwt_token') || ''; } catch (_) { return ''; }
}

function getAuthUser() {
  try {
    const raw = localStorage.getItem('patinhas_user');
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

// Avatar do usuário: a foto cadastrada ou, sem foto, um círculo com as iniciais do nome
function avatarDoUsuario(usuario) {
  const url = usuario && usuario.avatar_url;
  if (url && /^https?:|^data:image\//.test(url)) return url;
  const nome = String((usuario && usuario.nome) || '').trim();
  const partes = nome.split(/\s+/).filter(Boolean);
  const iniciais = ((partes[0] || '?')[0] + (partes.length > 1 ? partes[partes.length - 1][0] : '')).toUpperCase();
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#FFE3E4"/><text x="50" y="50" dy=".35em" text-anchor="middle" font-family="Figtree, Arial, sans-serif" font-size="40" font-weight="700" fill="#E04448">${iniciais.replace(/[<&>"]/g, '')}</text></svg>`;
  return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
}
if (typeof window !== 'undefined') window.avatarDoUsuario = avatarDoUsuario;

function setAuthSession(token, usuario) {
  try {
    if (token) localStorage.setItem('patinhas_jwt_token', token);
    if (usuario) {
      const safeUser = { ...usuario };
      delete safeUser.senha;
      delete safeUser.senha_hash;
      if (safeUser.cpf && !String(safeUser.cpf).includes('*')) {
        const d = String(safeUser.cpf).replace(/\D/g, '');
        safeUser.cpf = d.length === 11 ? `***.${d.slice(3, 6)}.${d.slice(6, 9)}-**` : '***';
      }
      localStorage.setItem('patinhas_user', JSON.stringify(safeUser));
      localStorage.setItem('userName', safeUser.nome || '');
      localStorage.setItem('userId', String(safeUser.id || ''));
      localStorage.setItem('isONG', (safeUser.perfil === 'ong' || safeUser.perfil === 'admin') ? 'true' : 'false');
    }
  } catch (_) {}
}

async function sha256Hex(text) {
  if (typeof crypto !== 'undefined' && crypto.subtle && typeof TextEncoder !== 'undefined') {
    const buf = new TextEncoder().encode(String(text));
    const hashBuf = await crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  return '';
}

// Encaminha para a tela de login quando não há sessão válida (exceto nas telas públicas de acesso/cadastro)
function redirectToLogin() {
  if (typeof window === 'undefined' || !window.location) return;
  const page = (window.location.pathname.split('/').pop() || '').toLowerCase();
  const publicPages = ['', 'index.html', '01-login.html', '02-cadastro-tipo.html', '03-cadastro-dados.html'];
  if (!publicPages.includes(page)) {
    window.location.href = '01-login.html';
  }
}

function clearAuthSession() {
  try {
    localStorage.removeItem('patinhas_jwt_token');
    localStorage.removeItem('patinhas_user');
    localStorage.removeItem('isONG');
    // Dados de navegação da conta anterior não podem vazar para a próxima conta no mesmo aparelho
    ['cached_db', 'lastMatchId', 'lastPetId', 'lastPetImg', 'lastPetName', 'userName', 'userId', 'swipedPetIds'].forEach(k => localStorage.removeItem(k));
  } catch (_) {}
  _memoryDbCache = null;
  _lastFetchTimestamp = 0;
}

// ============================================================================
// PREFERÊNCIAS POR USUÁRIO (pets já vistos, favoritos, boas-vindas, conversas lidas)
// Cada chave leva o id do usuário, para que duas contas no mesmo aparelho não se misturem.
// ============================================================================
function userKey(nome) {
  const u = getAuthUser();
  return `patinhas_${nome}_${u && u.id ? u.id : 'visitante'}`;
}

function readUserList(nome) {
  try { return JSON.parse(localStorage.getItem(userKey(nome)) || '[]'); } catch (_) { return []; }
}

function writeUserList(nome, lista) {
  try { localStorage.setItem(userKey(nome), JSON.stringify(lista)); } catch (_) {}
}

function getSwipedPetIds() { return readUserList('vistos').map(String); }
function addSwipedPetId(id) {
  const l = getSwipedPetIds();
  if (!l.includes(String(id))) { l.push(String(id)); writeUserList('vistos', l); }
}
function clearSwipedPetIds() { writeUserList('vistos', []); }

function getFavoritos() { return readUserList('favoritos').map(String); }
function isFavorito(id) { return getFavoritos().includes(String(id)); }
function toggleFavorito(id, valor) {
  let l = getFavoritos();
  const quer = valor === undefined ? !l.includes(String(id)) : Boolean(valor);
  l = l.filter(x => x !== String(id));
  if (quer) l.push(String(id));
  writeUserList('favoritos', l);
  return quer;
}

// Última mensagem lida por conversa (para o indicador de "não lida")
function getUltimaLida(matchId) {
  try { return Number((JSON.parse(localStorage.getItem(userKey('lidas')) || '{}'))[matchId] || 0); } catch (_) { return 0; }
}
function marcarConversaLida(matchId, ultimaMensagemId) {
  try {
    const mapa = JSON.parse(localStorage.getItem(userKey('lidas')) || '{}');
    mapa[matchId] = Math.max(Number(mapa[matchId] || 0), Number(ultimaMensagemId || 0));
    localStorage.setItem(userKey('lidas'), JSON.stringify(mapa));
  } catch (_) {}
}

// ============================================================================
// MODO TUTOR: depois da adoção o app passa a abrir em "Meus Pets"
// ============================================================================
function isTutorCached() {
  try { return localStorage.getItem(userKey('tutor')) === '1'; } catch (_) { return false; }
}

async function refreshTutorStatus() {
  const u = getAuthUser();
  if (!u || !getAuthToken() || u.perfil === 'ong' || u.perfil === 'admin') return { tutor: false, pets: [] };
  try {
    const pets = await apiRequest('/meus-pets', { method: 'GET', timeout: 4000 });
    const tutor = Array.isArray(pets) && pets.length > 0;
    localStorage.setItem(userKey('tutor'), tutor ? '1' : '0');
    return { tutor, pets: Array.isArray(pets) ? pets : [] };
  } catch (_) {
    return { tutor: isTutorCached(), pets: [] };
  }
}

// Página inicial de cada perfil depois do login
async function getHomePageForUser(usuario) {
  if (usuario && (usuario.perfil === 'ong' || usuario.perfil === 'admin')) return '15-painel-ong.html';
  const { tutor } = await refreshTutorStatus();
  return tutor ? '16-meus-pets.html' : '05-home-swipe.html';
}

const NAV_MEUS_PETS_HTML = '<a href="16-meus-pets.html" class="nav-item" data-nav="meus-pets"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/></svg><span>Meus Pets</span></a>';

// Acrescenta a aba "Meus Pets" na barra inferior quando o usuário já tem um pet adotado
function enhanceNavbar(tutor) {
  if (typeof document === 'undefined') return;
  document.querySelectorAll('.navbar').forEach(nav => {
    const existente = nav.querySelector('[data-nav="meus-pets"], a[href="16-meus-pets.html"]');
    if (tutor && !existente) {
      nav.insertAdjacentHTML('afterbegin', NAV_MEUS_PETS_HTML);
    } else if (!tutor && existente && !existente.classList.contains('active')) {
      existente.remove();
    }
  });
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  // Marca o app nativo (Capacitor) para o CSS ocupar a tela inteira e esconder a barra de status simulada
  const isNativeApp = Boolean(window.Capacitor && typeof window.Capacitor.isNativePlatform === 'function' && window.Capacitor.isNativePlatform());
  if (isNativeApp) document.documentElement.classList.add('is-native');

  document.addEventListener('DOMContentLoaded', () => {
    enhanceNavbar(isTutorCached());
    refreshTutorStatus().then(({ tutor }) => enhanceNavbar(tutor));
  });
}

// ============================================================================
// COMPONENTE VISUAL DE FEEDBACK HTTP (TOAST FLUTUANTE)
// ============================================================================
function showApiToast(type, message, duration = 3000) {
  if (typeof document === 'undefined') return;
  let toast = document.getElementById('patinhas-api-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'patinhas-api-toast';
    toast.style.cssText = `
      position: fixed;
      bottom: 24px;
      left: 50%;
      transform: translateX(-50%) translateY(100px);
      z-index: 999999;
      padding: 12px 20px;
      border-radius: 999px;
      font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
      font-size: 13px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 10px;
      box-shadow: 0 10px 25px rgba(0,0,0,0.2);
      transition: transform 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275), opacity 0.3s ease;
      opacity: 0;
      pointer-events: none;
    `;
    document.body.appendChild(toast);
  }

  const icons = {
    loading: 'loader-circle',
    success: 'circle-check',
    error: 'circle-alert'
  };

  const styles = {
    loading: 'background: #1E293B; color: #F8FAFC; border: 1px solid #334155;',
    success: 'background: #065F46; color: #ECFDF5; border: 1px solid #059669;',
    error: 'background: #991B1B; color: #FEF2F2; border: 1px solid #DC2626;'
  };

  toast.style.cssText += styles[type] || styles.loading;
  const iconSvg = (typeof window !== 'undefined' && window.ic) ? window.ic(icons[type] || 'info', 'ic-lg') : '';
  toast.innerHTML = `${iconSvg}<span>${escapeHtml(message)}</span>`;
  toast.style.transform = 'translateX(-50%) translateY(0)';
  toast.style.opacity = '1';

  if (toast._timer) clearTimeout(toast._timer);
  if (duration > 0) {
    toast._timer = setTimeout(() => {
      toast.style.transform = 'translateX(-50%) translateY(100px)';
      toast.style.opacity = '0';
    }, duration);
  }
}

// ============================================================================
// CLIENTE HTTP/REST CENTRALIZADO (com Interceptor de Token JWT e Timeout)
// ============================================================================
async function apiRequest(endpoint, { method = 'GET', body = null, timeout = 5000 } = {}) {
  const url = endpoint.startsWith('http') ? endpoint : `${API_BASE_URL}${endpoint}`;
  const headers = { 'Content-Type': 'application/json' };
  const token = getAuthToken();

  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);

  const fetchConfig = {
    method,
    headers,
    signal: controller.signal
  };

  if (body) {
    fetchConfig.body = JSON.stringify(body);
  }

  try {
    const response = await fetch(url, fetchConfig);
    clearTimeout(timer);

    let data = null;
    const contentType = response.headers.get('content-type');
    if (contentType && contentType.includes('application/json')) {
      data = await response.json();
    } else {
      data = await response.text();
    }

    if (!response.ok) {
      const errorMsg = (data && data.erro) ? data.erro : `Erro HTTP ${response.status}`;
      const err = new Error(errorMsg);
      err.status = response.status;
      err.data = data;
      throw err;
    }

    return data;
  } catch (error) {
    clearTimeout(timer);
    throw error;
  }
}

// ============================================================================
// SERVIÇOS DE NEGÓCIO DA API PATINHAS
// ============================================================================
const PatinhasAPI = {
  API_BASE_URL,
  getAuthToken,
  getAuthUser,
  setAuthSession,
  clearAuthSession,
  getHomePageForUser,
  refreshTutorStatus,
  isTutorCached,

  // Retorna o token da sessão atual. Sem sessão, leva o usuário à tela de login
  // (nunca autentica automaticamente com credenciais embutidas no cliente).
  async ensureAuth() {
    const token = getAuthToken();
    if (token) return token;
    redirectToLogin();
    return null;
  },

  async login(email, senha) {
    const data = await apiRequest('/auth/login', {
      method: 'POST',
      body: { email, senha }
    });
    clearAuthSession(); // não herda cache nem navegação de outra conta
    setAuthSession(data.token, data.usuario);
    return data;
  },

  async register(userData) {
    const data = await apiRequest('/auth/register', {
      method: 'POST',
      body: { ...userData, perfil: 'adotante' }
    });
    clearAuthSession(); // não herda cache nem navegação de outra conta
    setAuthSession(data.token, data.usuario);
    return data;
  },

  async getMe() {
    return apiRequest('/auth/me', { method: 'GET' });
  },

  async getPets(status = '') {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    return apiRequest(`/pets${query}`, { method: 'GET' });
  },

  async createPet(petData) {
    return apiRequest('/pets', { method: 'POST', body: petData });
  },

  async updatePet(id, petData) {
    return apiRequest(`/pets/${id}`, { method: 'PUT', body: petData });
  },

  async deletePet(id) {
    return apiRequest(`/pets/${id}`, { method: 'DELETE' });
  },

  async getMatches() {
    return apiRequest('/matches', { method: 'GET' });
  },

  async createMatch(animalId, questionario) {
    if (!(await this.ensureAuth())) {
      const err = new Error('Faça login para continuar.');
      err.status = 401;
      throw err;
    }
    try {
      const res = await apiRequest('/matches', { method: 'POST', body: { animal_id: animalId, questionario } });
      invalidateDbCache();
      return res;
    } catch (err) {
      if (err && err.status === 401) {
        clearAuthSession();
        redirectToLogin();
      }
      throw err;
    }
  },

  async deleteMatch(matchId) {
    if (!(await this.ensureAuth())) {
      const err = new Error('Faça login para continuar.');
      err.status = 401;
      throw err;
    }
    try {
      const res = await apiRequest(`/matches/${matchId}`, { method: 'DELETE' });
      invalidateDbCache();
      return res;
    } catch (err) {
      if (err && err.status === 401) {
        clearAuthSession();
        redirectToLogin();
      }
      throw err;
    }
  },

  async enviarTermo(matchId) {
    return apiRequest(`/matches/${matchId}/enviar-termo`, { method: 'POST' });
  },

  async assinarTermo(matchId, assinaturaDigital) {
    return apiRequest(`/matches/${matchId}/assinar-termo`, {
      method: 'POST',
      body: { assinatura_digital: assinaturaDigital }
    });
  },

  async atualizarStatusMatch(matchId, status) {
    return apiRequest(`/matches/${matchId}/status`, {
      method: 'PATCH',
      body: { status }
    });
  },

  async enviarMensagem(matchId, texto) {
    if (!(await this.ensureAuth())) {
      const err = new Error('Faça login para continuar.');
      err.status = 401;
      throw err;
    }
    try {
      const res = await apiRequest(`/matches/${matchId}/messages`, {
        method: 'POST',
        body: { texto }
      });
      invalidateDbCache();
      return res;
    } catch (err) {
      if (err && err.status === 401) {
        clearAuthSession();
        redirectToLogin();
      }
      throw err;
    }
  },

  // --------------------------------------------------------------------------
  // Módulo de Resgates, Prontuário Veterinário e Acompanhamento Pós-Adoção
  // --------------------------------------------------------------------------
  async cadastrarResgate(resgateData) {
    return apiRequest('/resgates', { method: 'POST', body: resgateData });
  },

  async publicarPet(petId, dados = {}) {
    return apiRequest(`/pets/${petId}/publicar`, { method: 'POST', body: dados });
  },

  async getProntuario(petId) {
    return apiRequest(`/pets/${petId}/prontuario`, { method: 'GET' });
  },

  async adicionarEventoProntuario(petId, eventoData) {
    return apiRequest(`/pets/${petId}/prontuario`, { method: 'POST', body: eventoData });
  },

  async retificarEventoProntuario(petId, eventoId, retificacaoData) {
    return apiRequest(`/pets/${petId}/prontuario/${eventoId}/retificar`, { method: 'POST', body: retificacaoData });
  },

  async getAgendaPet(petId) {
    return apiRequest(`/pets/${petId}/agenda`, { method: 'GET' });
  },

  async getMeusPets() {
    return apiRequest('/meus-pets', { method: 'GET' });
  },

  async registrarAcompanhamento(petId, dados) {
    return apiRequest(`/meus-pets/${petId}/acompanhamento`, { method: 'POST', body: dados });
  },

  async getMarcosTutor() {
    return apiRequest('/tutor/marcos', { method: 'GET' });
  },

  async getIndicacaoTutor() {
    return apiRequest('/tutor/indicacao', { method: 'GET' });
  },

  // --------------------------------------------------------------------------
  // Segurança, Integridade Criptográfica SHA-256 e Auditoria (Etapa 4)
  // --------------------------------------------------------------------------
  sha256Hex,

  async verificarIntegridadeProntuario(petId) {
    return apiRequest(`/pets/${petId}/prontuario/integridade`, { method: 'GET' });
  },

  async verificarIntegridadeTermo(matchId) {
    return apiRequest(`/matches/${matchId}/integridade`, { method: 'GET' });
  },

  async getAuditLogs() {
    return apiRequest('/security/audit-logs', { method: 'GET' });
  }
};

if (typeof window !== 'undefined') {
  window.PatinhasAPI = PatinhasAPI;
}

// ============================================================================
// SINCRONIZAÇÃO DE DADOS DAS TELAS COM O SERVIDOR REST (SQLite)
// ============================================================================
function normalizeDbState(state) {
  if (!state || typeof state !== 'object') return DEFAULT_SEED_DB;
  if (!Array.isArray(state.pets) || state.pets.length === 0) {
    state.pets = DEFAULT_SEED_DB.pets;
  }
  if (!Array.isArray(state.matches)) state.matches = [];
  if (!Array.isArray(state.chats)) {
    state.chats = [];
    for (const m of state.matches) {
      if (Array.isArray(m.messages)) {
        for (const msg of m.messages) {
          state.chats.push({
            matchId: String(m.id),
            sender: msg.sender || msg.remetente_perfil || 'ong',
            text: msg.text || msg.texto || '',
            isTermo: Boolean(msg.isTermo || msg.is_termo),
            time: msg.time || msg.horario || '12:00'
          });
        }
      }
    }
  }
  preloadPetImages(state.pets);
  return state;
}

function getLocalCache() {
  if (_memoryDbCache) return _memoryDbCache;
  try {
    const raw = localStorage.getItem('cached_db');
    if (raw) {
      _memoryDbCache = normalizeDbState(JSON.parse(raw));
      return _memoryDbCache;
    }
  } catch (_) {}
  return null;
}

async function loadDb(forceRefresh = false) {
  const cached = getLocalCache();
  const now = Date.now();

  if (!forceRefresh && cached && (now - _lastFetchTimestamp < CACHE_FRESHNESS_MS)) {
    return cached;
  }

  // Visitante sem sessão: carrega apenas o catálogo público de animais
  if (!getAuthToken()) {
    try {
      const pets = await apiRequest(`/pets?t=${now}`, { method: 'GET', timeout: 3000 });
      if (Array.isArray(pets)) {
        _memoryDbCache = normalizeDbState({ pets, matches: [], chats: [] });
        _lastFetchTimestamp = Date.now();
        return _memoryDbCache;
      }
    } catch (_) {}
    if (cached) return cached;
    return DEFAULT_SEED_DB;
  }

  // Consulta o Servidor próprio API HTTP/REST (Node.js + SQLite)
  try {
    const remoteState = await apiRequest(`/state?t=${now}`, { method: 'GET', timeout: 3000 });
    if (remoteState && Array.isArray(remoteState.pets)) {
      _memoryDbCache = normalizeDbState(remoteState);
      _lastFetchTimestamp = Date.now();
      try { localStorage.setItem('cached_db', JSON.stringify(_memoryDbCache)); } catch (_) {}
      return _memoryDbCache;
    }
  } catch (err) {
    if (err && err.status === 401) {
      // Sessão expirada ou inválida: encerra a sessão e mostra só o catálogo público
      clearAuthSession();
      invalidateDbCache();
      return loadDb(true);
    }
  }

  // Se o servidor estiver indisponível ou em primeira carga, retorna cache local
  if (cached) return cached;
  return DEFAULT_SEED_DB;
}

// Atualiza apenas o cache local das telas. Toda alteração de dados deve usar as rotas
// dedicadas da API (PatinhasAPI.*), que aplicam RBAC, máquina de estados e auditoria.
// A antiga sincronização em massa via PUT /api/state foi descontinuada por ser destrutiva.
async function saveDb(dbData) {
  const normalized = normalizeDbState(dbData);
  _memoryDbCache = normalized;
  _lastFetchTimestamp = Date.now();
  try { localStorage.setItem('cached_db', JSON.stringify(normalized)); } catch (_) {}
  return false;
}

if (typeof window !== 'undefined') {
  Object.assign(window, {
    getSwipedPetIds, addSwipedPetId, clearSwipedPetIds,
    getFavoritos, isFavorito, toggleFavorito,
    getUltimaLida, marcarConversaLida,
    enhanceNavbar
  });
}
