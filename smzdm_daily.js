/**
 * 什么值得买 (SMZDM) 自动签到与 Cookie 获取脚本
 * 适用客户端：Quantumult X / Surge / Loon / Stash / Node.js
 *
 * ================== Quantumult X 配置说明 ==================
 * [rewrite_local]
 * # 打开什么值得买 App 进入「我的」页面或点击「签到」即可自动获取/更新 Cookie（获取成功后建议关闭该重写）
 * ^https?:\/\/user-api\.smzdm\.com\/(checkin|vip)$ url script-request-header https://raw.githubusercontent.com/wylcloud/DnsServer/master/smzdm_daily.js
 *
 * [task_local]
 * 10 8 * * * https://raw.githubusercontent.com/wylcloud/DnsServer/master/smzdm_daily.js, tag=什么值得买签到, enabled=true
 *
 * [mitm]
 * hostname = user-api.smzdm.com
 * ==========================================================
 */

const AppGetCookieRegex =
  /^https?:\/\/(user-api\.smzdm\.com\/(checkin(\/show_view_v2)?|vip|users\/info)|zhiyou\.smzdm\.com\/user\/info\/jsonp_get_current)/i;

const smzdmCookieKey = "smzdm_cookie";
const smzdmCookieIdKey = "smzdm_cookie_id";
const smzdmSkKey = "smzdm_sk";
const smzdmSigninKey = "smzdm_signin";
const smzdmMissionKey = "smzdm_mission";
const smzdmLotteryKey = "smzdm_lottery";
const smzdmCheckBlackRoom = "smzdm_blackroom";
const smzdmSyncQinglongKey = "smzdm_sync_qinglong";
const scriptName = "什么值得买";
const clickFavArticleMaxTimes = 7;

// App 协议常量（对齐 11.1.98 客户端签名与设备标识机制）
const APP_VERSION = "11.1.98";
const APP_VERSION_REV = "1198";
const SIGN_KEY = "apr1$AwP!wRRT$gJ/q.X24poeBInlUJC";
const SK_KEY = "geZm53XAspb02exN";
const DEVICE_SALT = "smzdm_script_device_v1";
const DEVICE_ALPHABET =
  "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const SERVER_TIME_URL = "https://app-api.smzdm.com/get_server_time";
const SERVER_TIME_MAX_AGE = 5 * 60 * 1000;
const DEFAULT_USER_AGENT_APP = `smzdm_android_V${APP_VERSION} rv:${APP_VERSION_REV} (Redmi Note 3;Android10.0;zh)smzdmapp`;

const $ = MagicJS(scriptName, "INFO");

// ==================== 内置纯 JS 加密模块 (MD5 / SHA-256 / DES-ECB) ====================
// @formatter:off
!function(n){function t(n,t){var r=(65535&n)+(65535&t);return(n>>16)+(t>>16)+(r>>16)<<16|65535&r}function r(n,t){return n<<t|n>>>32-t}function e(n,e,o,u,c,f){return t(r(t(t(e,n),t(u,f)),c),o)}function o(n,t,r,o,u,c,f){return e(t&r|~t&o,n,t,u,c,f)}function u(n,t,r,o,u,c,f){return e(t&o|r&~o,n,t,u,c,f)}function c(n,t,r,o,u,c,f){return e(t^r^o,n,t,u,c,f)}function f(n,t,r,o,u,c,f){return e(r^(t|~o),n,t,u,c,f)}function i(n,r){n[r>>5]|=128<<r%32,n[14+(r+64>>>9<<4)]=r;var e,i,a,d,h,l=1732584193,g=-271733879,v=-1732584194,m=271733878;for(e=0;e<n.length;e+=16){i=l,a=g,d=v,h=m,g=f(g=f(g=f(g=f(g=c(g=c(g=c(g=c(g=u(g=u(g=u(g=u(g=o(g=o(g=o(g=o(g,v=o(v,m=o(m,l=o(l,g,v,m,n[e],7,-680876936),g,v,n[e+1],12,-389564586),l,g,n[e+2],17,606105819),m,l,n[e+3],22,-1044525330),v=o(v,m=o(m,l=o(l,g,v,m,n[e+4],7,-176418897),g,v,n[e+5],12,1200080426),l,g,n[e+6],17,-1473231341),m,l,n[e+7],22,-45705983),v=o(v,m=o(m,l=o(l,g,v,m,n[e+8],7,1770035416),g,v,n[e+9],12,-1958414417),l,g,n[e+10],17,-42063),m,l,n[e+11],22,-1990404162),v=o(v,m=o(m,l=o(l,g,v,m,n[e+12],7,1804603682),g,v,n[e+13],12,-40341101),l,g,n[e+14],17,-1502002290),m,l,n[e+15],22,1236535329),v=u(v,m=u(m,l=u(l,g,v,m,n[e+1],5,-165796510),g,v,n[e+6],9,-1069501632),l,g,n[e+11],14,643717713),m,l,n[e],20,-373897302),v=u(v,m=u(m,l=u(l,g,v,m,n[e+5],5,-701558691),g,v,n[e+10],9,38016083),l,g,n[e+15],14,-660478335),m,l,n[e+4],20,-405537848),v=u(v,m=u(m,l=u(l,g,v,m,n[e+9],5,568446438),g,v,n[e+14],9,-1019803690),l,g,n[e+3],14,-187363961),m,l,n[e+8],20,1163531501),v=u(v,m=u(m,l=u(l,g,v,m,n[e+13],5,-1444681467),g,v,n[e+2],9,-51403784),l,g,n[e+7],14,1735328473),m,l,n[e+12],20,-1926607734),v=c(v,m=c(m,l=c(l,g,v,m,n[e+5],4,-378558),g,v,n[e+8],11,-2022574463),l,g,n[e+11],16,1839030562),m,l,n[e+14],23,-35309556),v=c(v,m=c(m,l=c(l,g,v,m,n[e+1],4,-1530992060),g,v,n[e+4],11,1272893353),l,g,n[e+7],16,-155497632),m,l,n[e+10],23,-1094730640),v=c(v,m=c(m,l=c(l,g,v,m,n[e+13],4,681279174),g,v,n[e],11,-358537222),l,g,n[e+3],16,-722521979),m,l,n[e+6],23,76029189),v=c(v,m=c(m,l=c(l,g,v,m,n[e+9],4,-640364487),g,v,n[e+12],11,-421815835),l,g,n[e+15],16,530742520),m,l,n[e+2],23,-995338651),v=f(v,m=f(m,l=f(l,g,v,m,n[e],6,-198630844),g,v,n[e+7],10,1126891415),l,g,n[e+14],15,-1416354905),m,l,n[e+5],21,-57434055),v=f(v,m=f(m,l=f(l,g,v,m,n[e+12],6,1700485571),g,v,n[e+3],10,-1894986606),l,g,n[e+10],15,-1051523),m,l,n[e+1],21,-2054922799),v=f(v,m=f(m,l=f(l,g,v,m,n[e+8],6,1873313359),g,v,n[e+15],10,-30611744),l,g,n[e+6],15,-1560198380),m,l,n[e+13],21,1309151649),v=f(v,m=f(m,l=f(l,g,v,m,n[e+4],6,-145523070),g,v,n[e+11],10,-1120210379),l,g,n[e+2],15,718787259),m,l,n[e+9],21,-343485551),l=t(l,i),g=t(g,a),v=t(v,d),m=t(m,h)}return[l,g,v,m]}function a(n){var t,r="",e=32*n.length;for(t=0;t<e;t+=8){r+=String.fromCharCode(n[t>>5]>>>t%32&255)}return r}function d(n){var t,r=[];for(r[(n.length>>2)-1]=void 0,t=0;t<r.length;t+=1){r[t]=0}var e=8*n.length;for(t=0;t<e;t+=8){r[t>>5]|=(255&n.charCodeAt(t/8))<<t%32}return r}function h(n){return a(i(d(n),8*n.length))}function l(n,t){var r,e,o=d(n),u=[],c=[];for(u[15]=c[15]=void 0,o.length>16&&(o=i(o,8*n.length)),r=0;r<16;r+=1){u[r]=909522486^o[r],c[r]=1549556828^o[r]}return e=i(u.concat(d(t)),512+8*t.length),a(i(c.concat(e),640))}function g(n){var t,r,e="";for(r=0;r<n.length;r+=1){t=n.charCodeAt(r),e+="0123456789abcdef".charAt(t>>>4&15)+"0123456789abcdef".charAt(15&t)}return e}function v(n){return unescape(encodeURIComponent(n))}function m(n){return h(v(n))}function p(n){return g(m(n))}function s(n,t){return l(v(n),v(t))}function C(n,t){return g(s(n,t))}function A(n,t,r){return t?r?s(t,n):C(t,n):r?m(n):p(n)}$.md5=A}(this);
// @formatter:on

function sha256Bytes(str) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  const raw = unescape(encodeURIComponent(str));
  const bitLen = raw.length * 8;
  const bytes = [];
  for (let i = 0; i < raw.length; i++) bytes.push(raw.charCodeAt(i));
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
  bytes.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);

  let H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];
  for (let off = 0; off < bytes.length; off += 64) {
    const W = new Array(64);
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      W[i] =
        ((bytes[j] << 24) |
          (bytes[j + 1] << 16) |
          (bytes[j + 2] << 8) |
          bytes[j + 3]) >>>
        0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        (rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3)) >>> 0;
      const s1 =
        (rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10)) >>> 0;
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    const cur = [a, b, c, d, e, f, g, h];
    H = H.map((v, idx) => (v + cur[idx]) >>> 0);
  }
  const out = [];
  for (const w of H) {
    out.push((w >>> 24) & 255, (w >>> 16) & 255, (w >>> 8) & 255, w & 255);
  }
  return out;
}

const DES = (() => {
  const IP = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
  ];
  const FP = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
  ];
  const PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
  ];
  const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
  const PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
  ];
  const E = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
  ];
  const S = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
  ];
  const P = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
  ];
  const B64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function utf8ToBytes(str) {
    const encoded = unescape(encodeURIComponent(str));
    const bytes = [];
    for (let i = 0; i < encoded.length; i++) bytes.push(encoded.charCodeAt(i));
    return bytes;
  }

  function bytesToUtf8(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(s));
  }

  function bytesToBits(bytes) {
    const bits = new Array(bytes.length * 8);
    for (let i = 0; i < bytes.length; i++) {
      for (let b = 0; b < 8; b++) {
        bits[i * 8 + b] = (bytes[i] >>> (7 - b)) & 1;
      }
    }
    return bits;
  }

  function bitsToBytes(bits) {
    const bytes = new Array(bits.length >>> 3);
    for (let i = 0; i < bytes.length; i++) {
      let v = 0;
      for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
      bytes[i] = v;
    }
    return bytes;
  }

  function permute(bits, table) {
    const out = new Array(table.length);
    for (let i = 0; i < table.length; i++) out[i] = bits[table[i] - 1];
    return out;
  }

  function buildSubKeys(keyBytes) {
    const keyBits = bytesToBits(keyBytes.slice(0, 8));
    const cd = permute(keyBits, PC1);
    let C = cd.slice(0, 28);
    let D = cd.slice(28, 56);
    const subKeys = [];
    for (let r = 0; r < 16; r++) {
      const sh = SHIFTS[r];
      C = C.slice(sh).concat(C.slice(0, sh));
      D = D.slice(sh).concat(D.slice(0, sh));
      subKeys.push(permute(C.concat(D), PC2));
    }
    return subKeys;
  }

  function processBlock(block8, subKeys, decrypt) {
    const ip = permute(bytesToBits(block8), IP);
    let L = ip.slice(0, 32);
    let R = ip.slice(32, 64);
    for (let r = 0; r < 16; r++) {
      const K = subKeys[decrypt ? 15 - r : r];
      const ER = permute(R, E);
      const sBits = new Array(32);
      for (let box = 0; box < 8; box++) {
        const off = box * 6;
        const b0 = ER[off] ^ K[off];
        const b1 = ER[off + 1] ^ K[off + 1];
        const b2 = ER[off + 2] ^ K[off + 2];
        const b3 = ER[off + 3] ^ K[off + 3];
        const b4 = ER[off + 4] ^ K[off + 4];
        const b5 = ER[off + 5] ^ K[off + 5];
        const row = (b0 << 1) | b5;
        const col = (b1 << 3) | (b2 << 2) | (b3 << 1) | b4;
        const val = S[box][row * 16 + col];
        sBits[box * 4] = (val >>> 3) & 1;
        sBits[box * 4 + 1] = (val >>> 2) & 1;
        sBits[box * 4 + 2] = (val >>> 1) & 1;
        sBits[box * 4 + 3] = val & 1;
      }
      const fOut = permute(sBits, P);
      const nextR = new Array(32);
      for (let i = 0; i < 32; i++) nextR[i] = L[i] ^ fOut[i];
      L = R;
      R = nextR;
    }
    return bitsToBytes(permute(R.concat(L), FP));
  }

  function bytesToBase64(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i];
      const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += B64[b0 >>> 2];
      out += B64[((b0 & 3) << 4) | (b1 >>> 4)];
      out += i + 1 < bytes.length ? B64[((b1 & 15) << 2) | (b2 >>> 6)] : "=";
      out += i + 2 < bytes.length ? B64[b2 & 63] : "=";
    }
    return out;
  }

  function base64ToBytes(b64) {
    const clean = String(b64).replace(/[^A-Za-z0-9+/]/g, "");
    const bytes = [];
    for (let i = 0; i < clean.length; i += 4) {
      const c0 = B64.indexOf(clean[i]);
      const c1 = B64.indexOf(clean[i + 1]);
      const c2 = i + 2 < clean.length ? B64.indexOf(clean[i + 2]) : -1;
      const c3 = i + 3 < clean.length ? B64.indexOf(clean[i + 3]) : -1;
      if (c0 < 0 || c1 < 0) break;
      bytes.push((c0 << 2) | (c1 >>> 4));
      if (c2 >= 0) bytes.push(((c1 & 15) << 4) | (c2 >>> 2));
      if (c3 >= 0) bytes.push(((c2 & 3) << 6) | c3);
    }
    return bytes;
  }

  function encryptECBBase64(plainUtf8, keyUtf8) {
    const data = utf8ToBytes(plainUtf8);
    const pad = 8 - (data.length % 8);
    for (let i = 0; i < pad; i++) data.push(pad);
    const subKeys = buildSubKeys(utf8ToBytes(keyUtf8));
    const out = [];
    for (let i = 0; i < data.length; i += 8) {
      const enc = processBlock(data.slice(i, i + 8), subKeys, false);
      for (let j = 0; j < 8; j++) out.push(enc[j]);
    }
    return bytesToBase64(out);
  }

  function decryptECBBase64(cipherB64, keyUtf8) {
    try {
      const data = base64ToBytes(cipherB64);
      if (!data.length || data.length % 8 !== 0) return "";
      const subKeys = buildSubKeys(utf8ToBytes(keyUtf8));
      const out = [];
      for (let i = 0; i < data.length; i += 8) {
        const dec = processBlock(data.slice(i, i + 8), subKeys, true);
        for (let j = 0; j < 8; j++) out.push(dec[j]);
      }
      const pad = out[out.length - 1];
      if (pad < 1 || pad > 8) return "";
      for (let i = 0; i < pad; i++) {
        if (out[out.length - 1 - i] !== pad) return "";
      }
      return bytesToUtf8(out.slice(0, out.length - pad));
    } catch {
      return "";
    }
  }

  return { encryptECBBase64, decryptECBBase64 };
})();

// ==================== 工具与协议辅助函数 ====================

let currentCookie = "";
let cachedServerTime = 0;
let cachedServerTimeAt = 0;

function randomStr(len = 18) {
  const chars = "0123456789";
  let str = "";
  for (let i = 0; i < len; i++) {
    str += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return str;
}

// App request_key = 8 位随机数 + 秒级时间戳
function makeRequestKey() {
  const rand8 = Math.floor(Math.random() * 90000000) + 10000000;
  return `${rand8}${Math.floor(Date.now() / 1000)}`;
}

function ensureObject(val) {
  if (val && typeof val === "object") return val;
  if (typeof val === "string") {
    try {
      const parsed = JSON.parse(val);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }
  return {};
}

function formatResp(val) {
  if (typeof val === "string") return val;
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function removeHtmlTags(str) {
  return String(str || "").replace(/<[^<]+?>/g, "");
}

function getCookieValue(cookie, name) {
  if (!cookie) return "";
  const match = String(cookie).match(
    new RegExp(`(?:^|;)\\s*${name}=([^;]*)`, "i")
  );
  return match ? match[1].trim() : "";
}

function hasCookieField(cookie, name) {
  return new RegExp(`(?:^|;)\\s*${name}=`, "i").test(String(cookie || ""));
}

function upsertCookieField(cookie, name, value) {
  const str = String(cookie || "").trim();
  const re = new RegExp(`(^|;)\\s*${name}=[^;]*`, "i");
  if (re.test(str)) {
    return str.replace(re, `$1 ${name}=${value}`).replace(/^\s+/, "");
  }
  return `${str.replace(/;?\s*$/, ";")} ${name}=${value};`;
}

function removeCookieField(cookie, name) {
  const re = new RegExp(`(^|;)\\s*${name}=[^;]*;?`, "ig");
  return String(cookie || "")
    .replace(re, "$1")
    .replace(/;\s*;+/g, "; ")
    .trim();
}

// 按账号 ID 确定性派生 32 位固定设备串（保证跨次运行设备指纹恒定）
function makeDeviceId(userId) {
  const digest = sha256Bytes(`${DEVICE_SALT}:${userId}`);
  let result = "";
  for (let i = 0; i < 32; i++) {
    result += DEVICE_ALPHABET.charAt(digest[i] % DEVICE_ALPHABET.length);
  }
  return result;
}

function makeSk(userId, deviceId) {
  return DES.encryptECBBase64(`${userId}${deviceId}`, SK_KEY);
}

function decodeSkDevice(sk, userId) {
  if (!sk || !userId) return "";
  const plain = DES.decryptECBBase64(sk, SK_KEY);
  const prefix = String(userId);
  return plain && plain.indexOf(prefix) === 0
    ? plain.slice(prefix.length)
    : "";
}

// 构造对齐 Android 11.1.98 客户端规范的 Cookie
function buildAndroidCookie(rawCookie, deviceId = "") {
  let c = String(rawCookie || "")
    .trim()
    .replace(/iphone/g, "android")
    .replace(/iPhone/g, "Android");

  c = upsertCookieField(c, "v", APP_VERSION);
  c = upsertCookieField(c, "device_smzdm_version_code", APP_VERSION_REV);
  c = upsertCookieField(c, "device_system_version", "10.0");
  c = upsertCookieField(c, "apk_partner_name", "smzdm_download");
  c = upsertCookieField(c, "partner_name", "smzdm_download");
  c = upsertCookieField(c, "device_smzdm", "android");
  c = upsertCookieField(c, "f", "android");
  c = upsertCookieField(c, "basic_v", "0");

  if (!hasCookieField(c, "device_type")) {
    c = upsertCookieField(c, "device_type", "");
  }

  ["smzdm_version", "device_smzdm_version", "device_name"].forEach((field) => {
    c = removeCookieField(c, field);
  });

  if (deviceId) {
    const rid = $.md5(deviceId);
    if (getCookieValue(c, "device_rid") !== rid) {
      c = upsertCookieField(c, "device_rid", rid);
    }
  } else if (!hasCookieField(c, "device_rid")) {
    const fallbackDev =
      getCookieValue(c, "device_id") || makeDeviceId("smzdm_fallback");
    c = upsertCookieField(c, "device_rid", $.md5(fallbackDev));
  }

  return c;
}

// 仅对 smzdm.com 域名且未显式指定 Cookie 的请求注入默认 Cookie（防止向 Bark 等外部通知泄露 Cookie）
$.http.interceptors.request.use((config) => {
  const url = (config && config.url) || "";
  if (
    currentCookie &&
    /\.smzdm\.com\b/i.test(url) &&
    config.headers &&
    !config.headers.Cookie &&
    !config.headers.cookie
  ) {
    config.headers.Cookie = currentCookie;
  }
  return config;
});

async function getServerTime() {
  if (
    cachedServerTime &&
    Date.now() - cachedServerTimeAt <= SERVER_TIME_MAX_AGE
  ) {
    return cachedServerTime;
  }
  const extractDate = (headers) => {
    if (!headers) return 0;
    const rawDate = headers.Date || headers.date;
    if (!rawDate) return 0;
    const ts = new Date(rawDate).getTime();
    return Number.isFinite(ts) && ts > 0 ? ts : 0;
  };
  await $.http
    .get({ url: SERVER_TIME_URL, timeout: 4000 })
    .then((resp) => {
      const ts = extractDate(resp && resp.headers);
      if (ts) {
        cachedServerTime = ts;
        cachedServerTimeAt = Date.now();
      }
    })
    .catch((err) => {
      const ts = extractDate(err && err.response && err.response.headers);
      if (ts) {
        cachedServerTime = ts;
        cachedServerTimeAt = Date.now();
      }
    });
  return cachedServerTime || Date.now();
}

// 生成带签名的表单参数及序列化字符串
async function buildSignedFormBody(extraParams = {}) {
  const serverMs = await getServerTime();
  const payload = {
    weixin: 1,
    basic_v: 0,
    f: "android",
    v: APP_VERSION,
    time: `${Math.round(serverMs / 1000)}000`,
    zhuanzai_ab: "",
    ...extraParams,
  };

  Object.keys(payload).forEach((k) => {
    if (payload[k] === undefined || payload[k] === null) delete payload[k];
  });

  const signKeys = Object.keys(payload)
    .filter((k) => payload[k] !== "")
    .sort();
  const signRaw = signKeys
    .map((k) => `${k}=${payload[k]}`)
    .join("&")
    .replace(/ /g, "");
  payload.sign = $.md5(`${signRaw}&key=${SIGN_KEY}`).toUpperCase();

  const encodedBody = Object.keys(payload)
    .map(
      (k) =>
        `${encodeURIComponent(k)}=${encodeURIComponent(String(payload[k]))}`
    )
    .join("&");

  return encodedBody;
}

function checkIsAuthExpired(obj) {
  if (!obj || typeof obj !== "object") return false;
  if (String(obj.logout) === "1") return true;
  const msg = String(obj.error_msg || "");
  return /请先登录|未登录|登录.*过期|登录.*失效/.test(msg);
}

async function postAppApi(url, androidCookie, data = {}) {
  const body = await buildSignedFormBody(data);
  return $.http
    .post({
      url,
      headers: {
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        Connection: "Keep-Alive",
        request_key: makeRequestKey(),
        "User-Agent": DEFAULT_USER_AGENT_APP,
        Cookie: androidCookie,
      },
      body,
    })
    .then((resp) => {
      const obj = ensureObject(resp.body);
      return {
        ok: String(obj.error_code) === "0",
        isAuthExpired: checkIsAuthExpired(obj),
        data: obj,
        raw: formatResp(resp.body),
      };
    })
    .catch((err) => {
      const respBody = err && err.response ? err.response.body : null;
      const obj = ensureObject(respBody);
      return {
        ok: false,
        isAuthExpired: checkIsAuthExpired(obj),
        data: obj,
        raw: respBody ? formatResp(respBody) : String((err && err.message) || err),
      };
    });
}

// ==================== 获取与验证用户信息 ====================

async function fetchAppVipInfo(androidCookie, token) {
  return postAppApi("https://user-api.smzdm.com/vip", androidCookie, {
    token,
    create_center_view: "",
  });
}

async function fetchWebCurrentInfo(rawCookie) {
  const ts = Date.now();
  return $.http
    .get({
      url: `https://zhiyou.smzdm.com/user/info/jsonp_get_current?with_avatar_ornament=1&callback=jQuery112403507528653716241_${ts}&_=${ts}`,
      headers: {
        Accept:
          "text/javascript, application/javascript, application/ecmascript, application/x-ecmascript, */*; q=0.01",
        "Accept-Language": "zh-CN,zh;q=0.9",
        Connection: "keep-alive",
        Host: "zhiyou.smzdm.com",
        Referer: "https://zhiyou.smzdm.com/user/",
        "User-Agent":
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        Cookie: rawCookie,
      },
    })
    .then((resp) => {
      const bodyStr =
        typeof resp.body === "string" ? resp.body : formatResp(resp.body);
      const match = /\(([\s\S]*)\)/.exec(bodyStr);
      if (!match) return { ok: false, isAuthExpired: false, data: {} };
      const obj = ensureObject(match[1]);
      const uid = obj.smzdm_id ? String(obj.smzdm_id) : "0";
      return {
        ok: uid !== "0",
        isAuthExpired: uid === "0",
        data: obj,
      };
    })
    .catch((err) => {
      $.logger.debug(`Web jsonp_get_current 请求失败：${err.message || err}`);
      return { ok: false, isAuthExpired: false, data: {} };
    });
}

async function fetchWebExpAssets(rawCookie) {
  return $.http
    .get({
      url: "https://zhiyou.smzdm.com/user/exp/",
      headers: {
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9",
        Host: "zhiyou.smzdm.com",
        Referer: "https://zhiyou.smzdm.com/user/",
        "User-Agent":
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        Cookie: rawCookie,
      },
    })
    .then((resp) => {
      const html = typeof resp.body === "string" ? resp.body : "";
      const result = {};
      const nickMatch = html.match(
        /info-stuff-nickname.*zhiyou\.smzdm\.com\/user[^<]*>([^<]*)</
      );
      if (nickMatch && nickMatch[1]) {
        result.nick_name = nickMatch[1].trim();
      }
      const assetsNumList = html.match(/assets-part[^<]*>(.*)</gi);
      if (assetsNumList && assetsNumList.length >= 7) {
        const pickNum = (item) => {
          const m = item && item.match(/assets-num[^<]*>([^<]*)</);
          return m && !Number.isNaN(Number(m[1])) ? Number(m[1]) : null;
        };
        result.point = pickNum(assetsNumList[0]);
        result.exp = pickNum(assetsNumList[2]);
        result.gold = pickNum(assetsNumList[4]);
        result.silver = pickNum(assetsNumList[6]);
      }
      return result;
    })
    .catch(() => ({}));
}

async function getUserProfile(rawCookie, androidCookie, token, fetchWebAssets = true) {
  const userInfo = {
    is_valid: false,
    auth_expired: false,
    smzdm_id: getCookieValue(rawCookie, "smzdm_id") || null,
    nick_name: null,
    avatar: null,
    has_checkin: null,
    daily_checkin_num: null,
    unread_msg: null,
    level: null,
    vip: null,
    exp: null,
    point: null,
    gold: null,
    silver: null,
    cards: null,
    blackroom_desc: "",
    blackroom_level: "",
  };
  if (userInfo.smzdm_id === "0") userInfo.smzdm_id = null;

  // 1. 优先调用 App 原生 /vip 接口校验登录态与等级经验
  const vipRes = await fetchAppVipInfo(androidCookie, token);
  if (vipRes.ok) {
    userInfo.is_valid = true;
    const envId = vipRes.data.smzdm_id;
    const vipPayload = ensureObject(vipRes.data.data);
    const base = ensureObject(vipPayload.base);
    const vip = ensureObject(vipPayload.vip);

    const uid =
      (envId && String(envId) !== "0" ? String(envId) : "") ||
      (base.user_smzdm_id && String(base.user_smzdm_id) !== "0"
        ? String(base.user_smzdm_id)
        : "");
    if (uid) userInfo.smzdm_id = uid;

    if (base.user_nickname || base.nickname) {
      userInfo.nick_name = base.user_nickname || base.nickname;
    }
    if (base.user_avatar || base.avatar) {
      const av = base.user_avatar || base.avatar;
      userInfo.avatar = av.indexOf("http") === 0 ? av : `https:${av}`;
    }
    if (vip.exp_level !== undefined && vip.exp_level !== null) {
      userInfo.vip = Number(vip.exp_level);
    }
    if (vip.exp_current !== undefined && vip.exp_current !== null) {
      userInfo.exp = Number(vip.exp_current);
    }
  } else if (vipRes.isAuthExpired) {
    userInfo.auth_expired = true;
  }

  // 2. 补充 Web jsonp_get_current（获取昵称、头像、连签状态、未读消息与小黑屋状态）
  const webRes = await fetchWebCurrentInfo(rawCookie);
  if (webRes.ok) {
    userInfo.is_valid = true;
    userInfo.auth_expired = false;
    const obj = webRes.data;
    if (obj.smzdm_id) userInfo.smzdm_id = String(obj.smzdm_id);
    if (obj.nickname) userInfo.nick_name = obj.nickname;
    if (obj.avatar) {
      userInfo.avatar =
        String(obj.avatar).indexOf("http") === 0
          ? obj.avatar
          : `https:${obj.avatar}`;
    }
    if (obj.checkin) {
      userInfo.has_checkin = Boolean(obj.checkin.has_checkin);
      if (obj.checkin.daily_checkin_num !== undefined) {
        userInfo.daily_checkin_num = Number(obj.checkin.daily_checkin_num);
      }
    }
    if (obj.unread && obj.unread.notice && obj.unread.notice.num !== undefined) {
      userInfo.unread_msg = Number(obj.unread.notice.num);
    }
    if (obj.level !== undefined) userInfo.level = obj.level;
    if (userInfo.vip === null && obj.vip_level !== undefined) {
      userInfo.vip = Number(obj.vip_level);
    }
    if (obj.blackroom_desc) userInfo.blackroom_desc = obj.blackroom_desc;
    if (obj.blackroom_level) userInfo.blackroom_level = obj.blackroom_level;

    // 仅在 Web 登录态有效时安全解析经验/积分/金币/碎银页，绝不抛出空指针异常
    if (fetchWebAssets) {
      const assets = await fetchWebExpAssets(rawCookie);
      if (!userInfo.nick_name && assets.nick_name) {
        userInfo.nick_name = assets.nick_name;
      }
      if (assets.point !== null && assets.point !== undefined) {
        userInfo.point = assets.point;
      }
      if (assets.exp !== null && assets.exp !== undefined) {
        userInfo.exp = assets.exp;
      }
      if (assets.gold !== null && assets.gold !== undefined) {
        userInfo.gold = assets.gold;
      }
      if (assets.silver !== null && assets.silver !== undefined) {
        userInfo.silver = assets.silver;
      }
    }
  } else if (!userInfo.is_valid && webRes.isAuthExpired) {
    userInfo.auth_expired = true;
  }

  if (!userInfo.nick_name && userInfo.smzdm_id) {
    userInfo.nick_name = `值友_${userInfo.smzdm_id}`;
  }

  return userInfo;
}

// ==================== Rewrite 捕获 Cookie ====================

async function getWebOrAppCookie() {
  try {
    const headers = ($.request && $.request.headers) || {};
    const rawCookie = (headers.cookie || headers.Cookie || "").trim();
    const sess = getCookieValue(rawCookie, "sess");

    if (!rawCookie || !sess) {
      $.logger.warning(
        "未在请求头中检测到登录凭证 (sess)，请确认已在什么值得买 App 登录。"
      );
      return;
    }

    const newCookieId = `sess=${sess}`;

    // 若拦截的是带 body 的 /checkin 请求，顺便提取真机 sk
    let capturedSk = "";
    if ($.request && typeof $.request.body === "string" && $.request.body) {
      const skMatch = $.request.body.match(/(?:^|&)sk=([^&]*)/);
      if (skMatch && skMatch[1]) {
        capturedSk = decodeURIComponent(skMatch[1]).trim();
      }
    }

    // 快速去重：若本地任一账号已存储相同的有效 sess，则不重复弹窗或请求
    const existingSessions = $.data.allSessions(smzdmCookieKey);
    for (const sid of Object.keys(existingSessions)) {
      const savedCookie = existingSessions[sid];
      const savedCookieId = $.data.read(smzdmCookieIdKey, "", sid);
      if (
        getCookieValue(savedCookie, "sess") === sess &&
        savedCookieId === newCookieId
      ) {
        if (capturedSk) {
          const oldSk = $.data.read(smzdmSkKey, "", sid);
          if (oldSk !== capturedSk && decodeSkDevice(capturedSk, sid)) {
            $.data.write(smzdmSkKey, capturedSk, sid);
            $.logger.info(`已补充更新账号 [${sid}] 的真机 sk。`);
          }
        }
        $.logger.info(
          `当前捕获的登录凭证 (sess) 与本地账号 [${sid}] 存储一致，无需重复更新。`
        );
        return;
      }
    }

    // 验证新捕获的 Cookie 并获取账号 smzdm_id
    const tempAndroidCookie = buildAndroidCookie(rawCookie);
    const profile = await getUserProfile(
      rawCookie,
      tempAndroidCookie,
      sess,
      false
    );

    if (profile.auth_expired && !profile.is_valid) {
      $.logger.warning(
        "捕获到的 Cookie 登录态已失效，请在 App 退出并重新登录后再试。"
      );
      return;
    }

    const accountId =
      profile.smzdm_id ||
      getCookieValue(rawCookie, "smzdm_id") ||
      `user_${$.md5(sess).slice(0, 8)}`;

    $.data.write(smzdmCookieIdKey, newCookieId, accountId);
    $.data.write(smzdmCookieKey, rawCookie, accountId);
    if (capturedSk && decodeSkDevice(capturedSk, accountId)) {
      $.data.write(smzdmSkKey, capturedSk, accountId);
    }

    const displayName = profile.nick_name || accountId;
    $.logger.info(`成功写入账号 [${displayName}] (${accountId}) 的新 Cookie。`);
    $.notification.post(
      scriptName,
      `账号：${displayName}`,
      "🎈 获取/更新什么值得买 Cookie 成功！（可关闭获取 Cookie 重写规则）",
      {}
    );

    // 同步到青龙面板（保持原配置兼容）
    if ($.data.read(smzdmSyncQinglongKey, false) === true) {
      const oldQlId = await $.qinglong.read(smzdmCookieIdKey, "", accountId);
      if (oldQlId !== newCookieId) {
        await $.qinglong.write(smzdmCookieIdKey, newCookieId, accountId);
        await $.qinglong.write(smzdmCookieKey, rawCookie, accountId);
        $.logger.info(`已同步账号 [${accountId}] Cookie 至青龙面板。`);
        $.notification.post(
          `${scriptName} - ${displayName}`,
          "",
          `已将您的信息同步至青龙面板：\n${$.qinglong.url}\n如上述地址不是您所配置，请立即停用脚本并更改密码！`,
          {}
        );
      }
    }
  } catch (err) {
    $.logger.error(`获取什么值得买 Cookie 出现异常：${err.message || err}`);
  }
}

// ==================== App 端签到与连签奖励流程 ====================

async function getCheckinCard(androidCookie) {
  const res = await postAppApi(
    "https://user-api.smzdm.com/checkin/show_view_v2",
    androidCookie
  );
  return res.ok ? ensureObject(res.data.data) : null;
}

function hasContinueReward(card) {
  if (!card || !Array.isArray(card.rows)) return false;
  const item = card.rows.find(
    (r) => r && r.cell_data && r.cell_data.checkin_continue
  );
  return Boolean(
    item && item.cell_data.checkin_continue.continue_checkin_reward_show
  );
}

async function claimExtraCheckinRewards(androidCookie) {
  const notes = [];

  // 1. 查询/领取常规签到奖励摘要
  const allRes = await postAppApi(
    "https://user-api.smzdm.com/checkin/all_reward",
    androidCookie
  );
  if (allRes.ok) {
    const d = ensureObject(allRes.data.data);
    const normal = ensureObject(d.normal_reward);
    const rewardAdd = ensureObject(normal.reward_add);
    const gift = ensureObject(normal.gift);
    const line1 = rewardAdd.title
      ? `${rewardAdd.title}: ${rewardAdd.content}`
      : removeHtmlTags(gift.content);
    const line2 = gift.title
      ? `${gift.title}: ${gift.content_str}`
      : removeHtmlTags(gift.sub_content);
    if (line1) notes.push(line1);
    if (line2) notes.push(line2);
  }

  // 2. 检查并领取连续签到额外里程碑奖励
  const updatedCard = await getCheckinCard(androidCookie);
  if (hasContinueReward(updatedCard)) {
    await $.utils.sleep(1500);
    const extraRes = await postAppApi(
      "https://user-api.smzdm.com/checkin/extra_reward",
      androidCookie
    );
    if (extraRes.ok) {
      const ed = ensureObject(extraRes.data.data);
      const egift = ensureObject(ed.gift);
      const extraText = `${ed.title || "连签奖励"}: ${removeHtmlTags(
        egift.content
      )}`;
      $.logger.info(`领取连签额外奖励成功：${extraText}`);
      notes.push(extraText);
    }
  }

  return notes.join(" | ");
}

async function appSignin(androidCookie, token, sk) {
  // 模拟真实客户端先加载签到卡片，再提交 /checkin
  await getCheckinCard(androidCookie);
  await $.utils.sleep(600);

  let lastRes = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    lastRes = await postAppApi(
      "https://user-api.smzdm.com/checkin",
      androidCookie,
      {
        touchstone_event: "",
        sk,
        token,
        captcha: "",
      }
    );

    if (lastRes.ok) {
      const d = ensureObject(lastRes.data.data);
      const errMsg = String(lastRes.data.error_msg || "");
      const isRepeat = errMsg.indexOf("已签到") > -1;
      $.logger.info(
        isRepeat
          ? "App 端今日已签到（重复签到）"
          : `App 端签到成功（连续签到 ${d.daily_num || "?"} 天）`
      );

      await $.utils.sleep(1000);
      const rewardNote = await claimExtraCheckinRewards(androidCookie);

      return {
        ok: true,
        isRepeat,
        authExpired: false,
        checkinData: d,
        rewardNote,
        errMsg: "",
      };
    }

    // 登录态失效无需无意义重试，直接退出循环
    if (lastRes.isAuthExpired) {
      $.logger.error(
        `App 端签到失败：Cookie 已过期失效（${lastRes.data.error_msg || "请先登录"}）`
      );
      return {
        ok: false,
        isRepeat: false,
        authExpired: true,
        checkinData: {},
        rewardNote: "",
        errMsg: lastRes.data.error_msg || "Cookie已过期，请先登录",
      };
    }

    $.logger.warning(
      `App 端第 ${attempt} 次签到响应异常：${lastRes.raw}`
    );
    if (attempt < 3) {
      await $.utils.sleep(1500);
    }
  }

  const finalErr =
    (lastRes && lastRes.data && lastRes.data.error_msg) ||
    (lastRes && lastRes.raw) ||
    "未知接口异常";
  $.logger.error(`App 端签到最终失败：${finalErr}`);
  return {
    ok: false,
    isRepeat: false,
    authExpired: false,
    checkinData: {},
    rewardNote: "",
    errMsg: String(finalErr),
  };
}

// ==================== 可选附加任务（转盘抽奖 / 好文收藏，兼容旧版开关） ====================

async function lotteryDraw(rawCookie) {
  let activeId = "";
  await $.http
    .get({
      url: "https://m.smzdm.com/zhuanti/life/choujiang/",
      headers: {
        Accept:
          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-cn",
        Host: "m.smzdm.com",
        Cookie: rawCookie,
      },
    })
    .then((resp) => {
      const m =
        /name\s*=\s*"lottery_activity_id"\s+value\s*=\s*"([a-zA-Z0-9]+)"/.exec(
          String(resp.body || "")
        );
      if (m) activeId = m[1];
    })
    .catch((err) => {
      $.logger.warning(`获取每日抽奖 activeId 失败：${err.message || err}`);
    });

  if (!activeId) return "";

  const ts = Date.now();
  return $.http
    .get({
      url: `https://zhiyou.smzdm.com/user/lottery/jsonp_draw?callback=jQuery34109305207178886287_${ts}&active_id=${activeId}&_=${ts}`,
      headers: {
        Accept: "*/*",
        "Accept-Language": "zh-cn",
        Host: "zhiyou.smzdm.com",
        Referer: "https://m.smzdm.com/zhuanti/life/choujiang/",
        Cookie: rawCookie,
      },
    })
    .then((resp) => {
      const m = /\(([\s\S]*)\)/.exec(String(resp.body || ""));
      if (!m) return "抽奖响应解析失败";
      const obj = ensureObject(m[1]);
      return obj.error_msg || "";
    })
    .catch(() => "抽奖请求异常");
}

function clickFavArticle(articleId, rawCookie) {
  return $.http
    .post({
      url: "https://zhiyou.smzdm.com/user/favorites/ajax_favorite",
      headers: {
        Accept: "application/json, text/javascript, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        Host: "zhiyou.smzdm.com",
        Origin: "https://post.smzdm.com",
        Referer: "https://post.smzdm.com/",
        Cookie: rawCookie,
      },
      body: `article_id=${articleId}&channel_id=11&client_type=PC&event_key=%E6%94%B6%E8%97%8F&otype=%E6%94%B6%E8%97%8F&aid=${articleId}&cid=11&p=2&source=%E6%97%A0&atp=76&tagID=%E6%97%A0&sourcePage=https%3A%2F%2Fpost.smzdm.com%2F&sourceMode=%E6%97%A0`,
    })
    .then((resp) => {
      const obj = ensureObject(resp.body);
      return obj.error_code === 0 || obj.error_code === 2;
    })
    .catch(() => false);
}

async function favArticles(rawCookie) {
  let articlesId = [];
  let success = 0;
  await $.http
    .get({
      url: "https://post.smzdm.com/",
      headers: {
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        Host: "post.smzdm.com",
        Cookie: rawCookie,
      },
    })
    .then((resp) => {
      const list =
        String(resp.body || "").match(/data-article="[^"]+" data-type="zan"/gi) ||
        [];
      list.forEach((el) => {
        const m = el.match(/data-article="([^"]+)"/);
        if (m && m[1]) articlesId.push(m[1]);
      });
    })
    .catch((err) => {
      $.logger.warning(`获取待收藏文章列表失败：${err.message || err}`);
    });

  const targets = articlesId.slice(0, clickFavArticleMaxTimes);
  for (const articleId of targets) {
    if (await clickFavArticle(articleId, rawCookie)) success += 1;
    await $.utils.sleep(1000);
    await clickFavArticle(articleId, rawCookie);
    await $.utils.sleep(1000);
  }
  return success;
}

// ==================== 多账号主签到调度 ====================

async function multiUsersSignIn() {
  let sessionList = [];
  const allSessionNames = $.data.allSessionNames(smzdmCookieKey);

  if (allSessionNames && allSessionNames.length > 0) {
    sessionList = allSessionNames.map((s) => ({
      session: s,
      cookie: $.data.read(smzdmCookieKey, "", s),
    }));
  } else {
    // 兼容直接向 smzdm_cookie 填入单条纯字符串 Cookie 的场景
    const singleCookie = $.data.read(smzdmCookieKey, "");
    if (typeof singleCookie === "string" && singleCookie.indexOf("sess=") > -1) {
      sessionList = [{ session: "default", cookie: singleCookie }];
    }
  }

  if (sessionList.length === 0) {
    const tip =
      "未发现已保存的什么值得买 Cookie，请开启重写后打开 App 进入「我的」或点击「签到」获取。";
    $.logger.error(tip);
    $.notification.post(scriptName, "未找到可用 Cookie", tip, {
      "open-url": "smzdm://",
    });
    return;
  }

  $.logger.info(`当前共 ${sessionList.length} 个账号需要进行签到/任务。`);

  for (let index = 0; index < sessionList.length; index++) {
    const { session, cookie: rawCookie } = sessionList[index];
    $.logger.info(`当前正在进行第 ${index + 1} 个账号 [${session}] 签到`);

    currentCookie = String(rawCookie || "").trim();
    const token = getCookieValue(currentCookie, "sess");

    if (!token) {
      const msg = `账号 [${session}] 的 Cookie 中缺少核心字段 sess，请重新抓包获取。`;
      $.logger.error(msg);
      $.notification.post(`${scriptName} - Cookie 无效`, `账号: ${session}`, msg, {});
      continue;
    }

    // 1. 先探测登录态与用户 ID
    const initialAndroidCookie = buildAndroidCookie(currentCookie);
    const beforeUserInfo = await getUserProfile(
      currentCookie,
      initialAndroidCookie,
      token,
      true
    );

    if (beforeUserInfo.auth_expired && !beforeUserInfo.is_valid) {
      const expMsg =
        "登录凭证 (sess) 已过期失效，请开启获取 Cookie 重写后打开什么值得买 App（进入「我的」页面或点击「签到」）重新获取。";
      $.logger.error(`账号 [${session}] Cookie 已过期失效，终止本次签到。`);
      $.notification.post(
        `${scriptName} - Cookie 已过期`,
        `账号: ${beforeUserInfo.nick_name || session}`,
        expMsg,
        { "open-url": "smzdm://" }
      );
      continue;
    }

    // 2. 确定 userId，派生/校准设备指纹与 sk
    const userId =
      beforeUserInfo.smzdm_id ||
      getCookieValue(currentCookie, "smzdm_id") ||
      (session !== "default" ? String(session) : "");

    let savedSk =
      session !== "default" ? $.data.read(smzdmSkKey, "", session) : "";
    let deviceId = "";
    let sk = "";

    if (savedSk && userId) {
      deviceId = decodeSkDevice(savedSk, userId);
      if (deviceId) {
        sk = savedSk;
      }
    }
    if (!sk && userId) {
      deviceId = makeDeviceId(userId);
      sk = makeSk(userId, deviceId);
    } else if (!sk) {
      sk = "1";
    }

    const alignedAndroidCookie = buildAndroidCookie(currentCookie, deviceId);

    // 3. 执行每日签到
    let signinResult = null;
    if ($.data.read(smzdmSigninKey, true) === true) {
      signinResult = await appSignin(alignedAndroidCookie, token, sk);

      if (signinResult.authExpired) {
        const expMsg =
          "签到接口返回「请先登录」，Cookie 已失效，请打开什么值得买 App 重新获取 Cookie。";
        $.notification.post(
          `${scriptName} - Cookie 已过期`,
          `账号: ${beforeUserInfo.nick_name || userId || session}`,
          expMsg,
          { "open-url": "smzdm://" }
        );
        continue;
      }
    }

    // 4. 可选附加任务（仅在用户主动开启对应持久化开关时执行）
    const extraTaskLines = [];
    if ($.data.read(smzdmLotteryKey, false) === true) {
      const lotteryMsg = await lotteryDraw(currentCookie);
      if (lotteryMsg) extraTaskLines.push(`抽奖：${lotteryMsg}`);
    }
    if ($.data.read(smzdmMissionKey, false) === true) {
      const favCount = await favArticles(currentCookie);
      extraTaskLines.push(`收藏任务：完成 ${favCount} 次`);
    }

    await $.utils.sleep(1500);

    // 5. 获取签到后的用户信息并融合 /checkin 返回的实时资产字段
    const afterUserInfo = await getUserProfile(
      currentCookie,
      alignedAndroidCookie,
      token,
      true
    );
    const cd = (signinResult && signinResult.checkinData) || {};

    const nickName =
      afterUserInfo.nick_name ||
      beforeUserInfo.nick_name ||
      (userId ? `值友_${userId}` : session);
    const vipLevel =
      afterUserInfo.vip !== null
        ? afterUserInfo.vip
        : beforeUserInfo.vip !== null
        ? beforeUserInfo.vip
        : "?";
    const dailyDays =
      cd.daily_num !== undefined
        ? Number(cd.daily_num)
        : cd.checkin_num !== undefined
        ? Number(cd.checkin_num)
        : afterUserInfo.daily_checkin_num !== null
        ? afterUserInfo.daily_checkin_num
        : beforeUserInfo.daily_checkin_num;

    const finalGold =
      cd.cgold !== undefined && !Number.isNaN(Number(cd.cgold))
        ? Number(cd.cgold)
        : afterUserInfo.gold;
    const finalSilver =
      cd.pre_re_silver !== undefined && !Number.isNaN(Number(cd.pre_re_silver))
        ? Number(cd.pre_re_silver)
        : afterUserInfo.silver;
    const finalPoint =
      cd.cpoints !== undefined && !Number.isNaN(Number(cd.cpoints))
        ? Number(cd.cpoints)
        : cd.cp !== undefined && !Number.isNaN(Number(cd.cp))
        ? Number(cd.cp)
        : afterUserInfo.point;
    const finalExp =
      afterUserInfo.exp !== null
        ? afterUserInfo.exp
        : cd.cexperience !== undefined && !Number.isNaN(Number(cd.cexperience))
        ? Number(cd.cexperience)
        : beforeUserInfo.exp;
    const finalCards = cd.cards !== undefined ? cd.cards : null;

    const title = `${scriptName} - ${nickName} V${vipLevel}`;

    // 小黑屋检测告警
    if (
      $.data.read(smzdmCheckBlackRoom, false) === true &&
      afterUserInfo.blackroom_desc
    ) {
      $.notification.post(
        title,
        "⚠️ 账户小黑屋提醒",
        `账户可能处于小黑屋状态，请谨慎使用脚本！\n描述：${afterUserInfo.blackroom_desc}`,
        {}
      );
    }

    // 构造副标题
    let subTitle = "";
    if (signinResult && !signinResult.ok) {
      subTitle = `❌ 签到失败: ${signinResult.errMsg}`;
    } else if (
      (signinResult && signinResult.isRepeat) ||
      (beforeUserInfo.has_checkin === true && afterUserInfo.has_checkin === true)
    ) {
      subTitle =
        dailyDays !== null && dailyDays !== undefined
          ? `今日已签到 | 连续签到 ${dailyDays} 天`
          : "今日已签到（重复签到）";
    } else {
      subTitle =
        dailyDays !== null && dailyDays !== undefined
          ? `⭐ 签到成功 | 已连续签到 ${dailyDays} 天`
          : "⭐ 签到成功";
    }

    // 构造通知正文与日志
    const diffStr = (beforeVal, afterVal) => {
      if (
        beforeVal !== null &&
        beforeVal !== undefined &&
        afterVal !== null &&
        afterVal !== undefined
      ) {
        const d = afterVal - beforeVal;
        return d > 0 ? `(+${d})` : "";
      }
      return "";
    };

    const assetPartsLine1 = [];
    if (finalGold !== null && finalGold !== undefined) {
      assetPartsLine1.push(
        `金币 ${finalGold}${diffStr(beforeUserInfo.gold, finalGold)}`
      );
    }
    if (finalSilver !== null && finalSilver !== undefined) {
      assetPartsLine1.push(
        `碎银 ${finalSilver}${diffStr(beforeUserInfo.silver, finalSilver)}`
      );
    }
    if (finalCards !== null && finalCards !== undefined) {
      assetPartsLine1.push(`补签卡 ${finalCards}`);
    }

    const assetPartsLine2 = [];
    if (finalExp !== null && finalExp !== undefined) {
      assetPartsLine2.push(
        `经验 ${finalExp}${diffStr(beforeUserInfo.exp, finalExp)}`
      );
    }
    if (finalPoint !== null && finalPoint !== undefined) {
      assetPartsLine2.push(
        `积分 ${finalPoint}${diffStr(beforeUserInfo.point, finalPoint)}`
      );
    }
    if (
      afterUserInfo.unread_msg !== null &&
      afterUserInfo.unread_msg !== undefined
    ) {
      assetPartsLine2.push(`未读 ${afterUserInfo.unread_msg}`);
    }

    const bodyLines = [];
    if (assetPartsLine1.length) bodyLines.push(assetPartsLine1.join(" | "));
    if (assetPartsLine2.length) bodyLines.push(assetPartsLine2.join(" | "));
    if (signinResult && signinResult.rewardNote) {
      bodyLines.push(`奖励：${signinResult.rewardNote}`);
    }
    if (extraTaskLines.length) {
      bodyLines.push(extraTaskLines.join(" | "));
    }

    const content = bodyLines.join("\n");
    $.logger.info(
      `昵称：${nickName}\n状态：${subTitle}\n详情：\n${content || "无额外资产明细"}`
    );

    const notifyOpts = afterUserInfo.avatar
      ? { "media-url": afterUserInfo.avatar }
      : {};
    $.notification.post(title, subTitle, content, notifyOpts);

    $.logger.info(`第 ${index + 1} 个账号签到流程完毕`);
    if (index < sessionList.length - 1) {
      await $.utils.sleep(3000);
    }
  }
}

(async () => {
  if ($.isRequest && $.request && AppGetCookieRegex.test($.request.url)) {
    await getWebOrAppCookie();
  } else {
    await multiUsersSignIn();
  }
  $.done();
})();

/**
 * MagicJS 3.0.0 Runtime
 */
// @formatter:off
function MagicJS(scriptName="MagicJS",logLevel="INFO"){const MagicEnvironment=()=>{const isLoon=typeof $loon!=="undefined";const isQuanX=typeof $task!=="undefined";const isNode=typeof module!=="undefined";const isSurge=typeof $httpClient!=="undefined"&&!isLoon;const isStorm=typeof $storm!=="undefined";const isStash=typeof $environment!=="undefined"&&typeof $environment["stash-build"]!=="undefined";const isSurgeLike=isSurge||isLoon||isStorm||isStash;const isScriptable=typeof importModule!=="undefined";return{isLoon:isLoon,isQuanX:isQuanX,isNode:isNode,isSurge:isSurge,isStorm:isStorm,isStash:isStash,isSurgeLike:isSurgeLike,isScriptable:isScriptable,get name(){if(isLoon){return"Loon"}else if(isQuanX){return"QuantumultX"}else if(isNode){return"NodeJS"}else if(isSurge){return"Surge"}else if(isScriptable){return"Scriptable"}else{return"unknown"}},get build(){if(isSurge){return $environment["surge-build"]}else if(isStash){return $environment["stash-build"]}else if(isStorm){return $storm.buildVersion}},get language(){if(isSurge||isStash){return $environment["language"]}},get version(){if(isSurge){return $environment["surge-version"]}else if(isStash){return $environment["stash-version"]}else if(isStorm){return $storm.appVersion}else if(isNode){return process.version}},get system(){if(isSurge){return $environment["system"]}else if(isNode){return process.platform}},get systemVersion(){if(isStorm){return $storm.systemVersion}},get deviceName(){if(isStorm){return $storm.deviceName}}}};const MagicLogger=(scriptName,logLevel="INFO")=>{let _level=logLevel;const logLevels={SNIFFER:6,DEBUG:5,INFO:4,NOTIFY:3,WARNING:2,ERROR:1,CRITICAL:0,NONE:-1};const logEmoji={SNIFFER:"",DEBUG:"",INFO:"",NOTIFY:"",WARNING:"❗ ",ERROR:"❌ ",CRITICAL:"❌ ",NONE:""};const _log=(msg,level="INFO")=>{if(!(logLevels[_level]<logLevels[level.toUpperCase()]))console.log(`[${level}] [${scriptName}]\n${logEmoji[level.toUpperCase()]}${msg}\n`)};const setLevel=logLevel=>{_level=logLevel};return{getLevel:()=>{return _level},setLevel:setLevel,sniffer:msg=>{_log(msg,"SNIFFER")},debug:msg=>{_log(msg,"DEBUG")},info:msg=>{_log(msg,"INFO")},notify:msg=>{_log(msg,"NOTIFY")},warning:msg=>{_log(msg,"WARNING")},error:msg=>{_log(msg,"ERROR")},retry:msg=>{_log(msg,"RETRY")}}};return new class{constructor(scriptName,logLevel){this._startTime=Date.now();this.version="3.0.0";this.scriptName=scriptName;this.env=MagicEnvironment();this.logger=MagicLogger(scriptName,logLevel);this.http=typeof MagicHttp==="function"?MagicHttp(this.env,this.logger):undefined;this.data=typeof MagicData==="function"?MagicData(this.env,this.logger):undefined;this.notification=typeof MagicNotification==="function"?MagicNotification(this.scriptName,this.env,this.logger,this.http):undefined;this.utils=typeof MagicUtils==="function"?MagicUtils(this.env,this.logger):undefined;this.qinglong=typeof MagicQingLong==="function"?MagicQingLong(this.env,this.data,this.logger):undefined;if(typeof this.data!=="undefined"){let magicLoglevel=this.data.read("magic_loglevel");const barkUrl=this.data.read("magic_bark_url");if(magicLoglevel){this.logger.setLevel(magicLoglevel.toUpperCase())}if(barkUrl){this.notification.setBark(barkUrl)}}}get isRequest(){return typeof $request!=="undefined"&&typeof $response==="undefined"}get isResponse(){return typeof $response!=="undefined"}get isDebug(){return this.logger.level==="DEBUG"}get request(){return typeof $request!=="undefined"?$request:undefined}get response(){if(typeof $response!=="undefined"){if($response.hasOwnProperty("status"))$response["statusCode"]=$response["status"];if($response.hasOwnProperty("statusCode"))$response["status"]=$response["statusCode"];return $response}else{return undefined}}done=(value={})=>{this._endTime=Date.now();let span=(this._endTime-this._startTime)/1e3;this.logger.info(`SCRIPT COMPLETED: ${span} S.`);if(typeof $done!=="undefined"){$done(value)}}}(scriptName,logLevel)}
function MagicHttp(env,logger){const phoneUA="Mozilla/5.0 (iPhone; CPU iPhone OS 13_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0.5 Mobile/15E148 Safari/604.1";const computerUA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4147.125 Safari/537.36 Edg/84.0.522.59";let axiosInstance;if(env.isNode){const axios=require("axios");axiosInstance=axios.create()}class InterceptorManager{constructor(isRequest=true){this.handlers=[];this.isRequest=isRequest}use(fulfilled,rejected,options){if(typeof fulfilled==="function"){logger.debug(`Register fulfilled ${fulfilled.name}`)}if(typeof rejected==="function"){logger.debug(`Register rejected ${rejected.name}`)}this.handlers.push({fulfilled:fulfilled,rejected:rejected,synchronous:options&&typeof options.synchronous==="boolean"?options.synchronous:false,runWhen:options?options.runWhen:null});return this.handlers.length-1}eject(id){if(this.handlers[id]){this.handlers[id]=null}}forEach(fn){this.handlers.forEach(element=>{if(element!==null){fn(element)}})}}function paramsToQueryString(config){let _config={...config};if(!!_config.params){if(!env.isNode){let qs=Object.keys(_config.params).map(key=>{const encodeKey=encodeURIComponent(key);_config.url=_config.url.replace(new RegExp(`${key}=[^&]*`,"ig"),"");_config.url=_config.url.replace(new RegExp(`${encodeKey}=[^&]*`,"ig"),"");return`${encodeKey}=${encodeURIComponent(_config.params[key])}`}).join("&");if(_config.url.indexOf("?")<0)_config.url+="?";if(!/(&|\?)$/g.test(_config.url)){_config.url+="&"}_config.url+=qs;delete _config.params;logger.debug(`Params to QueryString: ${_config.url}`)}}return _config}const mergeConfig=(method,configOrUrl)=>{let config=typeof configOrUrl==="object"?{headers:{},...configOrUrl}:{url:configOrUrl,headers:{}};if(!config.method){config["method"]=method}config=paramsToQueryString(config);if(config["rewrite"]===true){if(env.isSurge){config.headers["X-Surge-Skip-Scripting"]=false;delete config["rewrite"]}else if(env.isQuanX){config["hints"]=false;delete config["rewrite"]}}if(env.isSurgeLike){const contentType=config.headers["content-type"]||config.headers["Content-Type"];if(config["method"]!=="GET"&&contentType&&contentType.indexOf("application/json")>=0&&config.body instanceof Array){config.body=JSON.stringify(config.body);logger.debug(`Convert Array object to String: ${config.body}`)}}else if(env.isQuanX){if(config.hasOwnProperty("body")&&typeof config["body"]!=="string")config["body"]=JSON.stringify(config["body"]);config["method"]=method}else if(env.isNode){if(method==="POST"||method==="PUT"||method==="PATCH"||method==="DELETE"){config.data=config.data||config.body}else if(method==="GET"){config.params=config.params||config.body}delete config.body}return config};const modifyResponse=(resp,config=null)=>{if(resp){let _resp={...resp,config:resp.config||config,status:resp.statusCode||resp.status,body:resp.body||resp.data,headers:resp.headers||resp.header};if(typeof _resp.body==="string"){try{_resp.body=JSON.parse(_resp.body)}catch{}}delete _resp.data;return _resp}else{return resp}};const convertHeadersToLowerCase=headers=>{return Object.keys(headers).reduce((acc,key)=>{acc[key.toLowerCase()]=headers[key];return acc},{})};const convertHeadersToCamelCase=headers=>{return Object.keys(headers).reduce((acc,key)=>{const newKey=key.split("-").map(word=>word[0].toUpperCase()+word.slice(1)).join("-");acc[newKey]=headers[key];return acc},{})};const raiseExceptionByStatusCode=(resp,config=null)=>{if(!!resp&&resp.status>=400){logger.debug(`Raise exception when status code is ${resp.status}`);return{name:"RequestException",message:`Request failed with status code ${resp.status}`,config:config||resp.config,response:resp}}};const interceptors={request:new InterceptorManager,response:new InterceptorManager(false)};let requestInterceptorChain=[];let responseInterceptorChain=[];let synchronousRequestInterceptors=true;function interceptConfig(config){config=paramsToQueryString(config);logger.debug(`HTTP ${config["method"].toUpperCase()}:\n${JSON.stringify(config)}`);return config}function interceptResponse(resp){try{resp=!!resp?modifyResponse(resp):resp;logger.sniffer(`HTTP ${resp.config["method"].toUpperCase()}:\n${JSON.stringify(resp.config)}\nSTATUS CODE:\n${resp.status}\nRESPONSE:\n${typeof resp.body==="object"?JSON.stringify(resp.body):resp.body}`);const err=raiseExceptionByStatusCode(resp);if(!!err){return Promise.reject(err)}return resp}catch(err){logger.error(err);return resp}}const registerInterceptors=config=>{try{requestInterceptorChain=[];responseInterceptorChain=[];interceptors.request.forEach(interceptor=>{if(typeof interceptor.runWhen==="function"&&interceptor.runWhen(config)===false){return}synchronousRequestInterceptors=synchronousRequestInterceptors&&interceptor.synchronous;requestInterceptorChain.unshift(interceptor.fulfilled,interceptor.rejected)});interceptors.response.forEach(interceptor=>{responseInterceptorChain.push(interceptor.fulfilled,interceptor.rejected)})}catch(err){logger.error(`Failed to register interceptors: ${err}.`)}};const request=(method,config)=>{let dispatchRequest;const _method=method.toUpperCase();config=mergeConfig(_method,config);if(env.isNode){dispatchRequest=axiosInstance}else{if(env.isSurgeLike){dispatchRequest=config=>{return new Promise((resolve,reject)=>{$httpClient[method.toLowerCase()](config,(err,resp,body)=>{if(err){let newErr={name:err.name||err,message:err.message||err,stack:err.stack||err,config:config,response:modifyResponse(resp)};reject(newErr)}else{resp.config=config;resp.body=body;resolve(resp)}})})}}else{dispatchRequest=config=>{return new Promise((resolve,reject)=>{$task.fetch(config).then(resp=>{resp=modifyResponse(resp,config);const err=raiseExceptionByStatusCode(resp,config);if(err){return Promise.reject(err)}resolve(resp)}).catch(err=>{let newErr={name:err.message||err.error,message:err.message||err.error,stack:err.error,config:config,response:!!err.response?modifyResponse(err.response):null};reject(newErr)})})}}}let promise;registerInterceptors(config);const defaultRequestInterceptors=[interceptConfig,undefined];const defaultResponseInterceptors=[interceptResponse,undefined];if(!synchronousRequestInterceptors){logger.debug("Interceptors are executed in asynchronous mode");let chain=[dispatchRequest,undefined];Array.prototype.unshift.apply(chain,defaultRequestInterceptors);Array.prototype.unshift.apply(chain,requestInterceptorChain);chain=chain.concat(defaultResponseInterceptors);chain=chain.concat(responseInterceptorChain);promise=Promise.resolve(config);while(chain.length){try{let onFulfilled=chain.shift();let onRejected=chain.shift();if(!env.isNode&&config["timeout"]&&onFulfilled===dispatchRequest){onFulfilled=requestTimeout}if(typeof onFulfilled==="function"){logger.debug(`Executing request fulfilled ${onFulfilled.name}`)}if(typeof onRejected==="function"){logger.debug(`Executing request rejected ${onRejected.name}`)}promise=promise.then(onFulfilled,onRejected)}catch(err){logger.error(`request exception: ${err}`)}}return promise}else{logger.debug("Interceptors are executed in synchronous mode");Array.prototype.unshift.apply(requestInterceptorChain,defaultRequestInterceptors);requestInterceptorChain=requestInterceptorChain.concat([interceptConfig,undefined]);while(requestInterceptorChain.length){let onFulfilled=requestInterceptorChain.shift();let onRejected=requestInterceptorChain.shift();try{if(typeof onFulfilled==="function"){logger.debug(`Executing request fulfilled ${onFulfilled.name}`)}config=onFulfilled(config)}catch(error){if(typeof onRejected==="function"){logger.debug(`Executing request rejected ${onRejected.name}`)}onRejected(error);break}}try{if(!env.isNode&&config["timeout"]){promise=requestTimeout(config)}else{promise=dispatchRequest(config)}}catch(err){return Promise.reject(err)}Array.prototype.unshift.apply(responseInterceptorChain,defaultResponseInterceptors);while(responseInterceptorChain.length){promise=promise.then(responseInterceptorChain.shift(),responseInterceptorChain.shift())}return promise}function requestTimeout(config){try{const timer=new Promise((_,reject)=>{setTimeout(()=>{let err={message:`timeout of ${config["timeout"]}ms exceeded.`,config:config};reject(err)},config["timeout"])});return Promise.race([dispatchRequest(config),timer])}catch(err){logger.error(`Request Timeout exception: ${err}.`)}}};return{request:request,interceptors:interceptors,convertHeadersToLowerCase:convertHeadersToLowerCase,convertHeadersToCamelCase:convertHeadersToCamelCase,modifyResponse:modifyResponse,get:configOrUrl=>{return request("GET",configOrUrl)},post:configOrUrl=>{return request("POST",configOrUrl)},put:configOrUrl=>{return request("PUT",configOrUrl)},patch:configOrUrl=>{return request("PATCH",configOrUrl)},delete:configOrUrl=>{return request("DELETE",configOrUrl)},head:configOrUrl=>{return request("HEAD",configOrUrl)},options:configOrUrl=>{return request("OPTIONS",configOrUrl)}}}
function MagicData(env,logger){let node={fs:undefined,data:{}};if(env.isNode){node.fs=require("fs");try{node.fs.accessSync("./magic.json",node.fs.constants.R_OK|node.fs.constants.W_OK)}catch(err){node.fs.writeFileSync("./magic.json","{}",{encoding:"utf8"})}node.data=require("./magic.json")}const defaultValueComparator=(oldVal,newVal)=>{if(typeof newVal==="object"){return false}else{return oldVal===newVal}};const _typeConvertor=val=>{if(val==="true"){return true}else if(val==="false"){return false}else if(typeof val==="undefined"){return null}else{return val}};const _valConvertor=(val,default_,session,read_no_session)=>{if(session){try{if(typeof val==="string")val=JSON.parse(val);if(val["magic_session"]===true){val=val[session]}else{val=null}}catch{val=null}}if(typeof val==="string"&&val!=="null"){try{val=JSON.parse(val)}catch{}}if(read_no_session===false&&!!val&&val["magic_session"]===true){val=null}if((val===null||typeof val==="undefined")&&default_!==null&&typeof default_!=="undefined"){val=default_}val=_typeConvertor(val);return val};const convertToObject=obj=>{if(typeof obj==="string"){let data={};try{data=JSON.parse(obj);const type=typeof data;if(type!=="object"||data instanceof Array||type==="bool"||data===null){data={}}}catch{}return data}else if(obj instanceof Array||obj===null||typeof obj==="undefined"||obj!==obj||typeof obj==="boolean"){return{}}else{return obj}};const readForNode=(key,default_=null,session="",read_no_session=false,externalData=null)=>{let data=externalData||node.data;if(!!data&&typeof data[key]!=="undefined"&&data[key]!==null){val=data[key]}else{val=!!session?{}:null}val=_valConvertor(val,default_,session,read_no_session);return val};const read=(key,default_=null,session="",read_no_session=false,externalData=null)=>{let val="";if(externalData||env.isNode){val=readForNode(key,default_,session,read_no_session,externalData)}else{if(env.isSurgeLike){val=$persistentStore.read(key)}else if(env.isQuanX){val=$prefs.valueForKey(key)}val=_valConvertor(val,default_,session,read_no_session)}logger.debug(`READ DATA [${key}]${!!session?`[${session}]`:""} <${typeof val}>\n${JSON.stringify(val)}`);return val};const writeForNode=(key,val,session="",externalData=null)=>{let data=externalData||node.data;data=convertToObject(data);if(!!session){let obj=convertToObject(data[key]);obj["magic_session"]=true;obj[session]=val;data[key]=obj}else{data[key]=val}if(externalData!==null){externalData=data}return data};const write=(key,val,session="",externalData=null)=>{if(typeof val==="undefined"||val!==val){return false}if(!env.isNode&&(typeof val==="boolean"||typeof val==="number")){val=String(val)}let data="";if(externalData||env.isNode){data=writeForNode(key,val,session,externalData)}else{if(!session){data=val}else{if(env.isSurgeLike){data=!!$persistentStore.read(key)?$persistentStore.read(key):data}else if(env.isQuanX){data=!!$prefs.valueForKey(key)?$prefs.valueForKey(key):data}data=convertToObject(data);data["magic_session"]=true;data[session]=val}}if(!!data&&typeof data==="object"){data=JSON.stringify(data,null,4)}logger.debug(`WRITE DATA [${key}]${session?`[${session}]`:""} <${typeof val}>\n${JSON.stringify(val)}`);if(!externalData){if(env.isSurgeLike){return $persistentStore.write(data,key)}else if(env.isQuanX){return $prefs.setValueForKey(data,key)}else if(env.isNode){try{node.fs.writeFileSync("./magic.json",data);return true}catch(err){logger.error(err);return false}}}return true};const update=(key,val,session,comparator=defaultValueComparator,externalData=null)=>{val=_typeConvertor(val);const oldValue=read(key,null,session,false,externalData);if(comparator(oldValue,val)===true){return false}else{const result=write(key,val,session,externalData);let newVal=read(key,null,session,false,externalData);if(comparator===defaultValueComparator&&typeof newVal==="object"){return result}return comparator(val,newVal)}};const delForNode=(key,session,externalData)=>{let data=externalData||node.data;data=convertToObject(data);if(!!session){obj=convertToObject(data[key]);delete obj[session];data[key]=obj}else{delete data[key]}if(!!externalData){externalData=data}return data};const del=(key,session="",externalData=null)=>{let data={};if(externalData||env.isNode){data=delForNode(key,session,externalData);if(!externalData){node.fs.writeFileSync("./magic.json",JSON.stringify(data,null,4))}else{externalData=data}}else{if(!session){if(env.isStorm){return $persistentStore.remove(key)}else if(env.isSurgeLike){return $persistentStore.write(null,key)}else if(env.isQuanX){return $prefs.removeValueForKey(key)}}else{if(env.isSurgeLike){data=$persistentStore.read(key)}else if(env.isQuanX){data=$prefs.valueForKey(key)}data=convertToObject(data);delete data[session];const json=JSON.stringify(data,null,4);write(key,json)}}logger.debug(`DELETE KEY [${key}]${!!session?`[${session}]`:""}`)};const allSessionNames=(key,externalData=null)=>{let _sessions=[];let data=read(key,null,null,true,externalData);data=convertToObject(data);if(data["magic_session"]!==true){_sessions=[]}else{_sessions=Object.keys(data).filter(key=>key!=="magic_session")}logger.debug(`READ ALL SESSIONS [${key}] <${typeof _sessions}>\n${JSON.stringify(_sessions,null,4)}`);return _sessions};const allSessions=(key,externalData=null)=>{let _sessions={};let data=read(key,null,null,true,externalData);data=convertToObject(data);if(data["magic_session"]===true){_sessions={...data};delete _sessions["magic_session"]}logger.debug(`READ ALL SESSIONS [${key}] <${typeof _sessions}>\n${JSON.stringify(_sessions,null,4)}`);return _sessions};return{read:read,write:write,del:del,update:update,allSessions:allSessions,allSessionNames:allSessionNames,defaultValueComparator:defaultValueComparator,convertToObject:convertToObject}}
function MagicNotification(scriptName,env,logger,http){let _barkUrl=null;let _barkKey=null;const setBark=url=>{try{let _url=url.replace(/\/+$/g,"");_barkUrl=`${/^https?:\/\/([^/]*)/.exec(_url)[0]}/push`;_barkKey=/\/([^\/]+)\/?$/.exec(_url)[1]}catch(ex){logger.error(`Bark url error: ${ex}.`)}};function post(title=scriptName,subTitle="",body="",opts=""){const _adaptOpts=_opts=>{try{let newOpts={};if(typeof _opts==="string"){if(env.isLoon)newOpts={openUrl:_opts};else if(env.isQuanX)newOpts={"open-url":_opts};else if(env.isSurge)newOpts={url:_opts}}else if(typeof _opts==="object"){if(env.isLoon){newOpts["openUrl"]=!!_opts["open-url"]?_opts["open-url"]:"";newOpts["mediaUrl"]=!!_opts["media-url"]?_opts["media-url"]:""}else if(env.isQuanX){newOpts=!!_opts["open-url"]||!!_opts["media-url"]?_opts:{}}else if(env.isSurge){let openUrl=_opts["open-url"]||_opts["openUrl"];newOpts=openUrl?{url:openUrl}:{}}}return newOpts}catch(err){logger.error(`通知选项转换失败${err}`)}return _opts};opts=_adaptOpts(opts);if(arguments.length===1){title=scriptName;subTitle="",body=arguments[0]}logger.notify(`title:${title}\nsubTitle:${subTitle}\nbody:${body}\noptions:${typeof opts==="object"?JSON.stringify(opts):opts}`);if(env.isSurge){$notification.post(title,subTitle,body,opts)}else if(env.isLoon){if(!!opts)$notification.post(title,subTitle,body,opts);else $notification.post(title,subTitle,body)}else if(env.isQuanX){$notify(title,subTitle,body,opts)}if(_barkUrl&&_barkKey){bark(title,subTitle,body)}}function debug(title=scriptName,subTitle="",body="",opts=""){if(logger.getLevel()==="DEBUG"){if(arguments.length===1){title=scriptName;subTitle="";body=arguments[0]}this.post(title,subTitle,body,opts)}}function bark(title=scriptName,subTitle="",body="",opts=""){if(typeof http==="undefined"||typeof http.post==="undefined"){throw"Bark notification needs to import MagicHttp module."}let options={url:_barkUrl,headers:{"content-type":"application/json; charset=utf-8"},body:{title:title,body:subTitle?`${subTitle}\n${body}`:body,device_key:_barkKey}};http.post(options).catch(ex=>{logger.error(`Bark notify error: ${ex}`)})}return{post:post,debug:debug,bark:bark,setBark:setBark}}
function MagicUtils(env,logger){const retry=(fn,retries=5,interval=0,callback=null)=>{return(...args)=>{return new Promise((resolve,reject)=>{function _retry(...args){Promise.resolve().then(()=>fn.apply(this,args)).then(result=>{if(typeof callback==="function"){Promise.resolve().then(()=>callback(result)).then(()=>{resolve(result)}).catch(ex=>{if(retries>=1){if(interval>0)setTimeout(()=>_retry.apply(this,args),interval);else _retry.apply(this,args)}else{reject(ex)}retries--})}else{resolve(result)}}).catch(ex=>{logger.error(ex);if(retries>=1&&interval>0){setTimeout(()=>_retry.apply(this,args),interval)}else if(retries>=1){_retry.apply(this,args)}else{reject(ex)}retries--})}_retry.apply(this,args)})}};const formatTime=(time,fmt="yyyy-MM-dd hh:mm:ss")=>{let o={"M+":time.getMonth()+1,"d+":time.getDate(),"h+":time.getHours(),"m+":time.getMinutes(),"s+":time.getSeconds(),"q+":Math.floor((time.getMonth()+3)/3),S:time.getMilliseconds()};if(/(y+)/.test(fmt))fmt=fmt.replace(RegExp.$1,(time.getFullYear()+"").substr(4-RegExp.$1.length));for(let k in o)if(new RegExp("("+k+")").test(fmt))fmt=fmt.replace(RegExp.$1,RegExp.$1.length===1?o[k]:("00"+o[k]).substr((""+o[k]).length));return fmt};const now=()=>{return formatTime(new Date,"yyyy-MM-dd hh:mm:ss")};const today=()=>{return formatTime(new Date,"yyyy-MM-dd")};const sleep=time=>{return new Promise(resolve=>setTimeout(resolve,time))};const assert=(val,msg=null)=>{if(env.isNode){const _assert=require("assert");if(msg)_assert(val,msg);else _assert(val)}else{if(val!==true){let err=`AssertionError: ${msg||"The expression evaluated to a falsy value."}`;logger.error(err)}}};return{retry:retry,formatTime:formatTime,now:now,today:today,sleep:sleep,assert:assert}}
function MagicQingLong(env,data,logger){let qlUrl="";let qlName="";let qlClient="";let qlSecret="";let qlPwd="";let qlToken="";const magicJsonFileName="magic.json";const timeout=3e3;const http=(()=>MagicHttp(env,logger))();const init=(url,clientId,clientSecret,username,password)=>{qlUrl=url;qlClient=clientId;qlSecret=clientSecret;qlName=username;qlPwd=password};function readQingLongConfig(config){qlUrl=qlUrl||data.read("magic_qlurl");qlToken=qlToken||data.read("magic_qltoken");logger.debug(`QingLong url: ${qlUrl}\nQingLong token: ${qlToken}`);return config}function setBaseUrlAndTimeout(config){if(!qlUrl){qlUrl=data.read("magic_qlurl")}if(config.url.indexOf(qlUrl)<0){config.url=`${qlUrl}${config.url}`}return{...config,timeout:timeout}}function setTimestamp(config){config.params={...config.params,t:Date.now()};return config}async function setAuthorization(config){qlToken=qlToken||data.read("magic_qltoken","");if(!qlToken){await getToken()}config.headers["authorization"]=`Bearer ${qlToken}`;return config}function switchClientMode(config){qlClient=qlClient||data.read("magic_qlclient");if(!!qlClient){config.url=config.url.replace("/api/","/open/")}return config}async function refreshToken(error){try{const message=error.message||error.error||JSON.stringify(error);if((message.indexOf("NSURLErrorDomain")>=0&&message.indexOf("-1012")>=0||!!error.response&&error.response.status===401)&&!!error.config&&error.config.refreshToken!==true){logger.warning(`QingLong Panel token has expired`);logger.info("Refreshing the QingLong Panel token");await getToken();error.config["refreshToken"]=true;logger.info("Call the previous method again");return await http.request(error.config.method,error.config)}else{return Promise.reject(error)}}catch(ex){return Promise.reject(ex)}}http.interceptors.request.use(setBaseUrlAndTimeout,undefined);http.interceptors.request.use(switchClientMode,undefined,{runWhen:config=>{return config.url.indexOf("api/user/login")<0&&config.url.indexOf("open/auth/token")<0}});http.interceptors.request.use(setAuthorization,undefined,{runWhen:config=>{return config.url.indexOf("api/user/login")<0&&config.url.indexOf("open/auth/token")<0}});http.interceptors.request.use(setTimestamp,undefined,{runWhen:config=>{return config.url.indexOf("open/auth/token")<0}});http.interceptors.request.use(readQingLongConfig,undefined);http.interceptors.response.use(undefined,refreshToken);async function getToken(){qlClient=qlClient||data.read("magic_qlclient");qlSecret=qlSecret||data.read("magic_qlsecrt");qlName=qlName||data.read("magic_qlname");qlPwd=qlPwd||data.read("magic_qlpwd");if(qlUrl&&qlClient&&qlSecret){logger.info("Get token from QingLong Panel");await http.get({url:`/open/auth/token`,headers:{"content-type":"application/json"},params:{client_id:qlClient,client_secret:qlSecret}}).then(resp=>{if(Object.keys(resp.body).length>0&&resp.body.data&&resp.body.data.token){logger.info("Successfully logged in to QingLong Panel");qlToken=resp.body.data.token;data.write("magic_qltoken",qlToken)}else{throw new Error("Get QingLong Panel token failed.")}}).catch(err=>{logger.error(`Error logging in to QingLong Panel.\n${err.message||err}`)})}else if(qlUrl&&qlName&&qlPwd){await http.post({url:`/api/user/login`,headers:{"content-type":"application/json"},body:{username:qlName,password:qlPwd}}).then(resp=>{logger.info("Successfully logged in to QingLong Panel");qlToken=resp.body.data.token;data.write("magic_qltoken",qlToken)}).catch(err=>{logger.error(`Error logging in to QingLong Panel.\n${err.message||err}`)})}return qlToken}async function setEnv(name,value,id=null){qlUrl=qlUrl||data.read("magic_qlurl");if(id===null){let envIds=await setEnvs([{name:name,value:value}]);if(!!envIds&&envIds.length===1){return envIds[0]}}else{await http.put({url:`/api/envs`,headers:{"content-type":"application/json"},body:{name:name,value:value,id:id}}).then(resp=>{if(resp.body.code===200){logger.debug(`QINGLONG UPDATE ENV ${name} <${typeof value}> (${id})\n${JSON.stringify(value)}`);return true}else{logger.error(`Error adding environment variable from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error adding environment variable from QingLong Panel.\n${err.message||err}`);return false})}}async function setEnvs(envs){let envIds=[];await http.post({url:`/api/envs`,headers:{"content-type":"application/json"},body:envs}).then(resp=>{if(resp.body.code===200){resp.body.data.forEach(element=>{logger.debug(`QINGLONG ADD ENV ${element.name} <${typeof element.value}> (${element.id})\n${JSON.stringify(element)}`);envIds.push(element.id)})}else{logger.error(`Error adding environments variable from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error adding environments variable from QingLong Panel.\n${err.message||err}`)});return envIds}async function delEnvs(ids){return await http.delete({url:`/api/envs`,headers:{accept:"application/json","accept-language":"zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",connection:"keep-alive","content-type":"application/json;charset=UTF-8","user-agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.5005.63 Safari/537.36 Edg/102.0.1245.30"},body:ids}).then(resp=>{if(resp.body.code===200){logger.debug(`QINGLONG DELETE ENV IDS: ${ids}`);return true}else{logger.error(`Error deleting environments variable from QingLong Panel.\n${JSON.stringify(resp)}`);return false}}).catch(err=>{logger.error(`Error deleting environments variable from QingLong Panel.\n${err.message||err}`)})}async function getEnvs(name=null,searchValue="",retired=0){let envs=[];await http.get({url:`/api/envs`,headers:{"content-type":"application/json"},params:{searchValue:searchValue}}).then(resp=>{if(resp.body.code===200){const allEnvs=resp.body.data;if(!!name){let _envs=[];for(const env of allEnvs){if(env.name===name){envs.push(env)}}envs=_envs}envs=allEnvs}else{throw new Error(`Error reading environment variable from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{throw new Error(`Error reading environments variable from QingLong Panel.\n${err.message||err}`)});return envs}async function getEnv(id){let env=null;const allEnvs=await getEnvs();for(const _env of allEnvs){if(_env.id===id){env=_env;break}}return env}async function disableEnvs(ids){let result=false;await http.put({url:`/api/envs/disable`,headers:{accept:"application/json","accept-Language":"zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",connection:"keep-alive","content-type":"application/json;charset=UTF-8","user-agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.5005.63 Safari/537.36 Edg/102.0.1245.30"},body:ids}).then(resp=>{if(resp.body.code===200){logger.debug(`QINGLONG DISABLED ENV IDS: ${ids}`);result=true}else{logger.error(`Error disabling environments variable from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error disabling environments variable from QingLong Panel.\n${err.message||err}`)});return result}async function enableEnvs(ids){let result=false;await http.put({url:`/api/envs/enable`,headers:{accept:"application/json","accept-language":"zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",connection:"keep-alive","content-type":"application/json;charset=UTF-8","user-agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.5005.63 Safari/537.36 Edg/102.0.1245.30"},body:ids}).then(resp=>{if(resp.body.code===200){logger.debug(`QINGLONG ENABLED ENV IDS: ${ids}`);result=true}else{logger.error(`Error enabling environments variable from Qilong panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error enabling environments variable from Qilong panel.\n${err.message||err}`)});return result}async function addScript(name,path="",content=""){let result=false;await http.post({url:`/api/scripts`,headers:{"content-type":"application/json"},body:{filename:name,path:path,content:content}}).then(resp=>{if(resp.body.code===200){result=true}else{logger.error(`Error reading data from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error reading data from QingLong Panel.\n${err.message||err}`)});return result}async function getScript(name,path=""){let content="";await http.get({url:`/api/scripts/${name}`,params:{path:path}}).then(resp=>{if(resp.body.code===200){content=resp.body.data}else{throw new Error(`Error reading data from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{throw new Error(`Error reading data from QingLong Panel.\n${err.message||err}`)});return content}async function editScript(name,path="",content=""){let result=false;await http.put({url:`/api/scripts`,headers:{"content-type":"application/json"},body:{filename:name,path:path,content:content}}).then(resp=>{if(resp.body.code===200){result=true}else{logger.error(`Error reading data from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error reading data from QingLong Panel.\n${err.message||err}`)});return result}async function delScript(name,path=""){let result=false;await http.delete({url:`/api/scripts`,headers:{"content-type":"application/json"},body:{filename:name,path:path}}).then(resp=>{if(resp.body.code===200){result=true}else{logger.error(`Error reading data from QingLong Panel.\n${JSON.stringify(resp)}`)}}).catch(err=>{logger.error(`Error reading data from QingLong Panel.\n${err.message||err}`)});return result}async function write(key,val,session=""){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);let writeResult=data.write(key,val,session,qlData);qlContent=JSON.stringify(qlData,null,4);let editResult=await editScript(magicJsonFileName,"",qlContent);return editResult&&writeResult}async function batchWrite(...args){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);for(let arg of args){data.write(arg[0],arg[1],typeof arg[2]!=="undefined"?arg[2]:"",qlData)}qlContent=JSON.stringify(qlData,null,4);return await editScript(magicJsonFileName,"",qlContent)}async function update(key,val,session,comparator=data.defaultValueComparator){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);const updateResult=data.update(key,val,session,comparator,qlData);let editScriptResult=false;if(updateResult===true){qlContent=JSON.stringify(qlData,null,4);editScriptResult=await editScript(magicJsonFileName,"",qlContent)}return updateResult&&editScriptResult}async function batchUpdate(...args){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);for(let arg of args){data.update(arg[0],arg[1],typeof arg[2]!=="undefined"?arg[2]:"",typeof arg[3]!=="undefined"?arg["comparator"]:data.defaultValueComparator,qlData)}qlContent=JSON.stringify(qlData,null,4);return await editScript(magicJsonFileName,"",qlContent)}async function read(key,val,session="",read_no_session=false){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);return data.read(key,val,session,read_no_session,qlData)}async function batchRead(...args){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);let results=[];for(let arg of args){const result=data.read(arg[0],arg[1],typeof arg[2]!=="undefined"?arg[2]:"",typeof arg[3]==="boolean"?arg[3]:false,qlData);results.push(result)}return results}async function del(key,session=""){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);const delResult=data.del(key,session,qlData);qlContent=JSON.stringify(qlData,null,4);const editResult=await editScript(magicJsonFileName,"",qlContent);return delResult&&editResult}async function batchDel(...args){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);for(let arg of args){data.del(arg[0],typeof arg[1]!=="undefined"?arg[1]:"",qlData)}qlContent=JSON.stringify(qlData,null,4);return await editScript(magicJsonFileName,"",qlContent)}async function allSessionNames(key){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);return data.allSessionNames(key,qlData)}async function allSessions(key){let qlContent=await getScript(magicJsonFileName,"");let qlData=data.convertToObject(qlContent);return data.allSessions(key,qlData)}return{url:qlUrl||data.read("magic_qlurl"),init:init,getToken:getToken,setEnv:setEnv,setEnvs:setEnvs,getEnv:getEnv,getEnvs:getEnvs,delEnvs:delEnvs,disableEnvs:disableEnvs,enableEnvs:enableEnvs,addScript:addScript,getScript:getScript,editScript:editScript,delScript:delScript,write:write,read:read,del:del,update:update,batchWrite:batchWrite,batchRead:batchRead,batchUpdate:batchUpdate,batchDel:batchDel,allSessions:allSessions,allSessionNames:allSessionNames}}
// @formatter:on
