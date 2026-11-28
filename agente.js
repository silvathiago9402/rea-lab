(function () {
  'use strict';

  var CHAVE_CFG = 'rea-lab-agente-cfg-v1';
  var estado = { arquivos: [], mensagens: [], ocupado: false };
  var cfg = { base: 'https://api.openai.com/v1', modelo: 'gpt-4o-mini', chave: '' };

  var SISTEMA =
    'Você é um agente de engenharia reversa e segurança, em português. ' +
    'Trabalhe apenas com software que o usuário possui ou tem autorização legítima para analisar. ' +
    'Nunca ajude a quebrar licenças, burlar pagamentos, DRM ou proteções, nem a criar malware. ' +
    'Se pedirem isso, recuse de forma curta. ' +
    'Responda de forma objetiva e técnica, separando evidência, mapa, limites e desconhecidos. ' +
    'Use os dados dos artefatos carregados em vez de inventar. ' +
    'Quando precisar inspecionar os artefatos, chame as ferramentas disponíveis. ' +
    'Avisos de root/jailbreak e risco devem aparecer quando relevante.';

  var FERRAMENTAS_IA = [
    {
      name: 'obter_resumo',
      description: 'Retorna o resumo extraído de todos os artefatos carregados no navegador.',
      parameters: { type: 'object', properties: {} }
    },
    {
      name: 'listar_arquivos',
      description: 'Lista os arquivos carregados, com tipo e tamanho.',
      parameters: { type: 'object', properties: {} }
    },
    {
      name: 'buscar_texto',
      description: 'Busca uma palavra ou expressão nas strings do DEX, no manifesto, no texto e na captura de rede carregados.',
      parameters: {
        type: 'object',
        properties: { query: { type: 'string', description: 'Termo a procurar' } },
        required: ['query']
      }
    },
    {
      name: 'listar_permissoes',
      description: 'Lista permissões Android encontradas no manifesto e nas strings.',
      parameters: { type: 'object', properties: {} }
    },
    {
      name: 'gerar_hook_frida',
      description: 'Gera um script Frida para uma classe e método, sem executá-lo.',
      parameters: {
        type: 'object',
        properties: {
          classe: { type: 'string', description: 'Classe Java (ex.: com.exemplo.MainActivity ou Lcom/exemplo/MainActivity;)' },
          metodo: { type: 'string', description: 'Nome do método (ex.: onCreate)' }
        },
        required: ['classe']
      }
    },
    {
      name: 'salvar_markdown',
      description: 'Salva um texto Markdown no computador do usuário, como download local.',
      parameters: {
        type: 'object',
        properties: {
          titulo: { type: 'string' },
          conteudo: { type: 'string' }
        },
        required: ['conteudo']
      }
    }
  ];

  function el(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function md(texto) {
    var s = esc(texto);
    s = s.replace(/```([\s\S]*?)```/g, function (_, code) {
      return '<pre><code>' + code.replace(/^\n/, '') + '</code></pre>';
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    return s.replace(/\n/g, '<br>');
  }
  function norm(s) {
    return String(s || '').toLowerCase()
      .replace(/[áàâãä]/g, 'a').replace(/[éèêë]/g, 'e').replace(/[íìîï]/g, 'i')
      .replace(/[óòôõö]/g, 'o').replace(/[úùûü]/g, 'u').replace(/ç/g, 'c');
  }
  function fmt(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }

  function carregarCfg() {
    try {
      var v = JSON.parse(localStorage.getItem(CHAVE_CFG) || '{}');
      cfg.base = v.base || cfg.base;
      cfg.modelo = v.modelo || cfg.modelo;
      cfg.chave = v.chave || '';
    } catch (e) { /* mantém padrões */ }
    return cfg;
  }
  function salvarCfg() {
    cfg.base = el('cfgBase').value.trim() || 'https://api.openai.com/v1';
    cfg.modelo = el('cfgModelo').value.trim() || 'gpt-4o-mini';
    cfg.chave = el('cfgChave').value.trim();
    localStorage.setItem(CHAVE_CFG, JSON.stringify(cfg));
  }

  /* ---------- leitura de arquivos no navegador ---------- */

  function u16(dv, p) { return p >= 0 && p + 2 <= dv.byteLength ? dv.getUint16(p, true) : 0; }
  function u32(dv, p) { return p >= 0 && p + 4 <= dv.byteLength ? dv.getUint32(p, true) : 0; }

  function parseZip(buf) {
    var dv = new DataView(buf), u8 = new Uint8Array(buf);
    var i = -1, min = Math.max(0, u8.length - 66000);
    for (var p = u8.length - 22; p >= min; p--) {
      if (u32(dv, p) === 0x06054b50) { i = p; break; }
    }
    if (i < 0) throw new Error('ZIP/APK inválido ou com comentário muito grande');
    var total = u16(dv, i + 10), off = u32(dv, i + 16), entries = [], q = off;
    for (var n = 0; n < total && q + 46 <= u8.length; n++) {
      if (u32(dv, q) !== 0x02014b50) break;
      var method = u16(dv, q + 10);
      var csize = u32(dv, q + 20), usize = u32(dv, q + 24);
      var fn = u16(dv, q + 28), ex = u16(dv, q + 30), co = u16(dv, q + 32);
      var loff = u32(dv, q + 42);
      var nome = new TextDecoder('utf-8').decode(u8.subarray(q + 46, q + 46 + fn));
      entries.push({ name: nome, method: method, csize: csize, usize: usize, loff: loff });
      q += 46 + fn + ex + co;
    }
    return { dv: dv, u8: u8, entries: entries };
  }

  async function readEntry(z, e) {
    var dv = z.dv, u8 = z.u8, lo = e.loff;
    if (u32(dv, lo) !== 0x04034b50) throw new Error('Cabeçalho local inválido');
    var inicio = lo + 30 + u16(dv, lo + 26) + u16(dv, lo + 28);
    var comp = u8.subarray(inicio, inicio + e.csize);
    if (e.method === 0) return comp.slice();
    if (e.method === 8) {
      if (typeof DecompressionStream === 'undefined') {
        throw new Error('Navegador sem DecompressionStream: use Chrome/Edge/Firefox atualizado');
      }
      var fluxo = new Blob([comp]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
      return new Uint8Array(await new Response(fluxo).arrayBuffer());
    }
    throw new Error('Método de compressão não suportado: ' + e.method);
  }

  async function sha256(buf) {
    if (!window.crypto || !crypto.subtle) return '(indisponível — abra por https)';
    var d = await crypto.subtle.digest('SHA-256', buf);
    return Array.prototype.map.call(new Uint8Array(d), function (b) {
      return ('0' + b.toString(16)).slice(-2);
    }).join('');
  }

  function poolStrings(u8, dv, cursor) {
    var hs = u16(dv, cursor + 2), count = u32(dv, cursor + 8);
    var flags = u32(dv, cursor + 16), inicio = u32(dv, cursor + 20);
    var utf8 = (flags & 0x100) !== 0, out = new Array(Math.min(count, 20000));
    var base = cursor + hs, i;
    for (i = 0; i < out.length; i++) {
      var p = cursor + inicio + u32(dv, base + i * 4);
      if (p < 0 || p >= u8.length) { out[i] = ''; continue; }
      try {
        if (utf8) {
          var a = u8[p], n1 = (a & 0x80) ? ((a & 0x7f) << 8) | u8[p + 1] : a;
          p += (a & 0x80) ? 2 : 1;
          var b = u8[p], n2 = (b & 0x80) ? ((b & 0x7f) << 8) | u8[p + 1] : b;
          p += (b & 0x80) ? 2 : 1;
          out[i] = new TextDecoder('utf-8').decode(u8.subarray(p, Math.min(u8.length, p + n2)));
        } else {
          var n = u16(dv, p); p += 2;
          out[i] = new TextDecoder('utf-16le').decode(u8.subarray(p, Math.min(u8.length, p + n * 2)));
        }
      } catch (e) { out[i] = ''; }
    }
    return out;
  }

  function valorAxml(tipo, dados, strings) {
    switch (tipo & 0xff) {
      case 0x01: return '@' + (dados >>> 0).toString(16);
      case 0x02: return '?' + (dados >>> 0).toString(16);
      case 0x03: return strings[dados] || '';
      case 0x10: return '' + (dados | 0);
      case 0x11: return '0x' + (dados >>> 0).toString(16);
      case 0x12: return dados ? 'true' : 'false';
      case 0x04: {
        var tmp = new DataView(new ArrayBuffer(4));
        tmp.setUint32(0, dados >>> 0, true);
        return '' + tmp.getFloat32(0, true);
      }
      default: return '' + (dados >>> 0);
    }
  }

  function decodeAxml(u8) {
    var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    if (u16(dv, 0) !== 0x0003) throw new Error('AndroidManifest.xml não é binário AXML');
    var cursor = u16(dv, 2), strings = [], tags = [];
    while (cursor + 8 <= u8.length) {
      var tipo = u16(dv, cursor), hs = u16(dv, cursor + 2), size = u32(dv, cursor + 4);
      if (size < 8 || cursor + size > u8.length) break;
      if (tipo === 0x0001) {
        strings = poolStrings(u8, dv, cursor);
      } else if (tipo === 0x0102) {
        var ext = cursor + hs;
        if (ext + 20 <= cursor + size) {
          var tag = strings[u32(dv, ext + 4)] || '?';
          var ai = u16(dv, ext + 8), asz = u16(dv, ext + 10), qtd = u16(dv, ext + 12);
          var attrs = [], a = ext + ai;
          for (var i = 0; i < qtd && asz >= 20 && a + asz <= cursor + size; i++, a += asz) {
            var nome = strings[u32(dv, a + 4)] || '?';
            var raw = u32(dv, a + 8), dt = u8[a + 15] & 0xff, dados = u32(dv, a + 16);
            var valor = raw !== 0xffffffff ? (strings[raw] || '') : valorAxml(dt, dados, strings);
            attrs.push(nome + '="' + valor + '"');
          }
          tags.push({ tag: tag, linha: '<' + tag + (attrs.length ? ' ' + attrs.join(' ') : '') + '>' });
        }
      }
      cursor += size;
    }
    if (!tags.length) throw new Error('Nenhum elemento encontrado no manifesto');
    return tags;
  }

  function decodeDexStrings(u8) {
    var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    var qtd = u32(dv, 0x38), off = u32(dv, 0x3c), out = [];
    if (!qtd || !off || off + qtd * 4 > u8.length) return out;
    for (var i = 0; i < qtd && i < 200000; i++) {
      var p = u32(dv, off + i * 4);
      if (p >= u8.length) continue;
      var len = 0, shift = 0, b;
      do {
        b = u8[p++]; len |= (b & 0x7f) << shift; shift += 7;
      } while ((b & 0x80) && shift < 35 && p < u8.length);
      if (len <= 0 || len > 20000 || p + len > u8.length) continue;
      try { out.push(new TextDecoder('utf-8').decode(u8.subarray(p, p + len))); } catch (e) { /* ignora */ }
    }
    return out;
  }

  function unicos(lista) {
    var vistos = {}, out = [];
    lista.forEach(function (s) { if (!vistos[s]) { vistos[s] = 1; out.push(s); } });
    return out;
  }

  function ehFramework(c) {
    return /^L(android|androidx|java|javax|kotlin|kotlinx|com\/google|org\/apache)\//.test(c);
  }
  function ordenarClasses(lista) {
    return lista.filter(function (c) { return !ehFramework(c); })
      .concat(lista.filter(ehFramework));
  }

  async function analisarApk(nome, buf) {
    var z = parseZip(buf);
    var hash = await sha256(buf);
    var dex = [], libs = [], manifestEntry = null;
    z.entries.forEach(function (e) {
      if (/(^|\/)classes[^/]*\.dex$/.test(e.name)) dex.push(e);
      if (e.name.indexOf('lib/') === 0) libs.push(e.name);
      if (e.name === 'AndroidManifest.xml') manifestEntry = e;
    });

    var permissoes = [], exportados = [], manifesto = '';
    if (manifestEntry) {
      try {
        var tags = decodeAxml(await readEntry(z, manifestEntry));
        manifesto = tags.map(function (t) { return t.linha; }).join('\n');
        tags.forEach(function (t) {
          var m = t.linha.match(/\bname="([^"]+)"/);
          if (t.tag === 'uses-permission' && m) permissoes.push(m[1]);
          if (/="(true|-1)"/.test(t.linha) && /^(activity|service|receiver|provider)$/.test(t.tag)) {
            exportados.push(t.linha);
          }
        });
      } catch (e) { manifesto = 'Erro: ' + e.message; }
    }

    var strings = [];
    for (var i = 0; i < Math.min(dex.length, 6); i++) {
      try { strings = strings.concat(decodeDexStrings(await readEntry(z, dex[i]))); } catch (e) { /* ignora */ }
    }
    strings = unicos(strings);
    var urls = strings.filter(function (s) { return /^https?:\/\//.test(s); }).slice(0, 40);
    var chaves = strings.filter(function (s) {
      return /(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9]{16,})/.test(s);
    }).slice(0, 10);
    var classes = ordenarClasses(strings.filter(function (s) {
      return /^L[A-Za-z_$][\w$]*(?:\/[A-Za-z_$][\w$]*)+;$/.test(s);
    })).slice(0, 40);

    var r = [];
    r.push('=== APK: ' + nome + ' ===');
    r.push('Tamanho: ' + fmt(buf.byteLength) + ' | SHA-256: ' + hash);
    r.push('Entradas no ZIP: ' + z.entries.length + ' | DEX: ' + dex.length + ' | nativas (.so): ' + libs.length);
    r.push('');
    r.push('[PERMISSÕES] ' + (permissoes.length ? permissoes.join(', ') : '(nenhuma declarada)'));
    r.push('[COMPONENTES EXPORTADOS] ' + (exportados.length ? exportados.length + ' — ' + exportados.slice(0, 6).join(' | ') : '(nenhum explícito)'));
    r.push('[STRINGs DO DEX] total=' + strings.length);
    r.push('URLs: ' + (urls.length ? urls.slice(0, 12).join(' | ') : '(nenhuma)'));
    r.push('Possíveis chaves: ' + (chaves.length ? chaves.join(' | ') : '(nenhuma)'));
    r.push('Classes de exemplo: ' + (classes.length ? classes.slice(0, 10).join(' ') : '(nenhuma)'));
    r.push('Nativas: ' + (libs.length ? libs.slice(0, 10).join(' ') : '(nenhuma)'));
    if (manifesto) {
      r.push('');
      r.push('[MANIFESTO DECODIFICADO — trecho]');
      r.push(manifesto.split('\n').slice(0, 40).join('\n'));
    }
    return {
      tipo: 'apk', nome: nome, tamanho: buf.byteLength, resumo: r.join('\n'),
      dados: { permissoes: permissoes, exportados: exportados, urls: urls, chaves: chaves, classes: classes, libs: libs, hash: hash, manifesto: manifesto },
      bruto: { strings: strings }
    };
  }

  function analisarPcap(nome, buf) {
    var dv = new DataView(buf), u8 = new Uint8Array(buf);
    if (u8.length < 24) throw new Error('pcap muito curto');
    var magic = u32(dv, 0), big = false;
    if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) big = false;
    else if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) big = true;
    else throw new Error('Não é pcap clássico — exporte como pcap no Wireshark');
    function r16(p) { return big ? dv.getUint16(p, false) : dv.getUint16(p, true); }
    function r32(p) { return big ? dv.getUint32(p, false) : dv.getUint32(p, true); }
    var link = r32(20), p = 24, conv = {}, dns = [], http = [], pacotes = 0;

    function nomeDns(pos, fim) {
      var s = '', saltos = 0;
      while (pos < fim && saltos++ < 60) {
        var n = u8[pos++];
        if (n === 0) break;
        if ((n & 0xc0) === 0xc0) { pos++; break; }
        if (pos + n > fim) break;
        s += new TextDecoder('utf-8').decode(u8.subarray(pos, pos + n)) + '.';
        pos += n;
      }
      return s.charAt(s.length - 1) === '.' ? s.slice(0, -1) : s;
    }
    function texto(pos, fim) {
      var s = '';
      for (var i = pos; i < fim; i++) {
        var c = u8[i];
        if (c === 0) break;
        s += c === 13 ? '\n' : String.fromCharCode(c);
      }
      return s;
    }

    while (p + 16 <= u8.length && pacotes < 5000) {
      var incl = r32(p + 8); p += 16;
      if (incl <= 0 || p + incl > u8.length) break;
      var fim = p + incl, ip = p, tipo = -1;
      if (link === 1 && incl >= 14) {
        tipo = r16(p + 12); if (tipo !== 0x0800) { p += incl; pacotes++; continue; }
        ip = p + 14;
      } else if (link === 101 || link === 12) tipo = 0x0800;
      else if (link === 105 || link === 113) tipo = 0x86dd;
      else { p += incl; pacotes++; continue; }

      var origem, destino, proto, carga;
      if (tipo === 0x0800) {
        if (ip + 20 > fim) break;
        var ihl = (u8[ip] & 0x0f) * 4; if (ihl < 20) break;
        proto = u8[ip + 9];
        origem = u8[ip + 12] + '.' + u8[ip + 13] + '.' + u8[ip + 14] + '.' + u8[ip + 15];
        destino = u8[ip + 16] + '.' + u8[ip + 17] + '.' + u8[ip + 18] + '.' + u8[ip + 19];
        carga = ip + ihl;
      } else {
        if (ip + 40 > fim) break;
        proto = u8[ip + 6]; origem = 'IPv6'; destino = 'IPv6'; carga = ip + 40;
      }
      var sp = -1, dp = -1;
      if (proto === 6 && carga + 20 <= fim) {
        sp = r16(carga); dp = r16(carga + 2);
        carga += (u8[carga + 12] >> 4) * 4;
      } else if (proto === 17 && carga + 8 <= fim) {
        sp = r16(carga); dp = r16(carga + 2); carga += 8;
      }
      var nomeProto = proto === 6 ? 'TCP' : proto === 17 ? 'UDP' : proto === 1 ? 'ICMP' : '' + proto;
      var chave = origem + (sp >= 0 ? ':' + sp : '') + '  ->  ' + destino + (dp >= 0 ? ':' + dp : '') + '  [' + nomeProto + ']';
      conv[chave] = (conv[chave] || 0) + 1;

      if ((dp === 53 || sp === 53) && dns.length < 80 && carga + 12 <= fim && r16(carga + 4) > 0) {
        var q = nomeDns(carga + 12, fim);
        if (q && dns.indexOf(q) < 0) dns.push(q);
      }
      if ((dp === 80 || dp === 8080 || sp === 80) && http.length < 60 && carga < fim) {
        var linha = texto(carga, Math.min(fim, carga + 300));
        if (/^(GET|POST|PUT|HEAD|DELETE|OPTIONS) /.test(linha)) {
          var primeira = linha.split('\n')[0].trim(), host = '';
          linha.split('\n').forEach(function (l) {
            if (l.toLowerCase().indexOf('host:') === 0 && !host) host = l.slice(5).trim();
          });
          http.push(primeira + (host ? '  Host: ' + host : ''));
        }
      }
      p += incl; pacotes++;
    }

    var chavesConv = Object.keys(conv).sort(function (a, b) { return conv[b] - conv[a]; });
    var r = ['=== CAPTURA: ' + nome + ' ===', 'Pacotes: ' + pacotes + ' | conversas: ' + chavesConv.length +
      ' | DNS: ' + dns.length + ' | HTTP: ' + http.length, '', '[CONVERSAS]'];
    chavesConv.slice(0, 40).forEach(function (k) { r.push('  ' + conv[k] + 'x  ' + k); });
    r.push('', '[DNS]');
    r.push(dns.length ? dns.slice(0, 40).join('\n') : '  (nenhuma)');
    r.push('', '[HTTP]');
    r.push(http.length ? http.slice(0, 30).join('\n') : '  (nenhuma; HTTPS aparece só como TCP:443)');
    r.push('', '[LIMITES] TLS não é descriptografado; pcapng não é suportado; nada é enviado pela rede.');
    return {
      tipo: 'pcap', nome: nome, tamanho: buf.byteLength, resumo: r.join('\n'),
      dados: { conversas: chavesConv, dns: dns, http: http },
      bruto: { texto: r.join('\n') }
    };
  }

  function analisarTexto(nome, texto) {
    var urls = (texto.match(/https?:\/\/[^\s"'<>]{4,160}/g) || []).slice(0, 40);
    var perms = unicos(texto.match(/android\.permission\.[A-Z_]+/g) || []).slice(0, 40);
    var chaves = (texto.match(/(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9]{16,})/g) || []).slice(0, 10);
    var r = ['=== TEXTO: ' + nome + ' ===', 'Tamanho lido: ' + fmt(texto.length) +
      ' | linhas: ' + texto.split('\n').length, 'URLs: ' + (urls.length ? urls.slice(0, 10).join(' | ') : '(nenhuma)'),
      'Permissões citadas: ' + (perms.length ? perms.join(', ') : '(nenhuma)'),
      'Possíveis chaves: ' + (chaves.length ? chaves.join(' | ') : '(nenhuma)'), '', '[PRIMEIRAS LINHAS]',
      texto.split('\n').slice(0, 30).join('\n')];
    return {
      tipo: 'texto', nome: nome, tamanho: texto.length, resumo: r.join('\n'),
      dados: { urls: urls, permissoes: perms, chaves: chaves },
      bruto: { texto: texto.slice(0, 2000000) }
    };
  }

  async function analisarDex(nome, buf) {
    var u8 = new Uint8Array(buf);
    if (u8.length < 0x40 || String.fromCharCode.apply(null, u8.subarray(0, 3)) !== 'dex') {
      throw new Error('DEX inválido (magic diferente de dex)');
    }
    var versao = String.fromCharCode.apply(null, u8.subarray(4, 7));
    var strings = unicos(decodeDexStrings(u8));
    var urls = strings.filter(function (s) { return /^https?:\/\//.test(s); }).slice(0, 40);
    var perms = strings.filter(function (s) { return /^android\.permission\./.test(s); }).slice(0, 40);
    var chaves = strings.filter(function (s) {
      return /(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9]{16,})/.test(s);
    }).slice(0, 10);
    var classes = ordenarClasses(strings.filter(function (s) {
      return /^L[A-Za-z_$][\w$]*(?:\/[A-Za-z_$][\w$]*)+;$/.test(s);
    })).slice(0, 40);
    var hash = await sha256(buf);
    var r = ['=== DEX: ' + nome + ' ===', 'Versão: ' + versao + ' | Tamanho: ' + fmt(buf.byteLength) +
      ' | SHA-256: ' + hash, 'Strings lidas: ' + strings.length,
      'URLs: ' + (urls.length ? urls.slice(0, 12).join(' | ') : '(nenhuma)'),
      'Permissões citadas: ' + (perms.length ? perms.join(', ') : '(nenhuma)'),
      'Possíveis chaves: ' + (chaves.length ? chaves.join(' | ') : '(nenhuma)'),
      'Classes de exemplo: ' + (classes.length ? classes.slice(0, 10).join(' ') : '(nenhuma)')];
    return {
      tipo: 'dex', nome: nome, tamanho: buf.byteLength, resumo: r.join('\n'),
      dados: { urls: urls, permissoes: perms, chaves: chaves, classes: classes, hash: hash },
      bruto: { strings: strings }
    };
  }

  function resumo() {
    if (!estado.arquivos.length) return 'Nenhum artefato carregado até agora.';
    return estado.arquivos.map(function (a) { return a.resumo; }).join('\n\n=====\n\n').slice(0, 40000);
  }

  /* ---------- respostas locais (sem servidor, sem chave) ---------- */

  function classeFrida(s) {
    if (!s) return '';
    if (s.charAt(0) === 'L' && s.charAt(s.length - 1) === ';') return s.slice(1, -1).replace(/\//g, '.');
    return s;
  }
  function hookTexto(classe, metodo) {
    var c = classeFrida(classe);
    var m = metodo || 'onCreate';
    if (!c) return 'Não encontrei classe para sugerir. Carregue um APK ou informe a classe. Exemplo: gerar hook para com.exemplo.MainActivity onCreate.';
    return 'Script gerado no navegador — não é executado aqui. Copie para o PC e rode em ambiente autorizado:\n\n```\n' +
      'Java.perform(function () {\n' +
      '  try {\n' +
      '    var C = Java.use("' + c + '");\n' +
      '    C.' + m + '.implementation = function () {\n' +
      '      console.log("[rea] ' + c + '.' + m + ' chamado");\n' +
      '      var r = this.' + m + '.apply(this, arguments);\n' +
      '      console.log("[rea] retorno: " + r);\n' +
      '      return r;\n' +
      '    };\n' +
      '  } catch (e) { console.log("[rea] falha: " + e); }\n' +
      '});\n' +
      '```\n\nUso: `frida -U -f <pacote> -l hook.js`. Sem root, normalmente é preciso Gadget reempacotado ou emulador descartável.';
  }
  function primeiraClasse() {
    for (var i = 0; i < estado.arquivos.length; i++) {
      var cs = estado.arquivos[i].dados && estado.arquivos[i].dados.classes;
      if (cs && cs.length) {
        var atividade = cs.filter(function (c) { return /Activity;$/.test(c) && c.indexOf('$') < 0; })[0];
        return atividade || cs[0];
      }
    }
    return '';
  }
  function todasPermissoes() {
    var out = [];
    estado.arquivos.forEach(function (a) {
      ((a.dados && a.dados.permissoes) || []).forEach(function (p) { if (out.indexOf(p) < 0) out.push(p); });
    });
    return out;
  }
  function todasUrls() {
    var out = [];
    estado.arquivos.forEach(function (a) {
      ((a.dados && a.dados.urls) || []).forEach(function (u) { if (out.indexOf(u) < 0) out.push(u); });
    });
    return out;
  }
  function relatorioLocal() {
    var r = ['# Relatório REA assistido', '', 'Data: ' + new Date().toLocaleString('pt-BR'), '',
      '## Evidência', '- Hash(es): ' + estado.arquivos.map(function (a) {
        return a.nome + ' → ' + ((a.dados && a.dados.hash) || 'ver resumo');
      }).join('; '), '- Artefatos: ' + estado.arquivos.map(function (a) { return a.nome + ' (' + a.tipo + ')'; }).join(', '),
      '- Permissões: ' + (todasPermissoes().join(', ') || 'nenhuma detectada'),
      '- URLs: ' + (todasUrls().slice(0, 10).join(' | ') || 'nenhuma detectada'), '',
      '## Mapa', resumo().split('\n').slice(0, 30).join('\n'), '',
      '## Achados', '1. Preencher com impacto e severidade a partir das evidências acima.', '',
      '## Limites', '- Análise feita só no navegador: sem execução, sem depuração e sem código nativo descompilado.', '',
      '## Desconhecidos', '- Comportamento em execução, canais de rede reais e finalidade de cada chamada.'];
    return r.join('\n');
  }

  function responderLocal(q) {
    var n = norm(q);
    if (!estado.arquivos.length && /permiss|url|hash|nativ|hook|relatorio|document|captura|pcap|artefato/.test(n)) {
      return 'Ainda não há artefato carregado. Use “Escolher arquivos” ou arraste um APK, DEX, .pcap, .xml, .smali ou .txt para a área de upload. Enquanto isso, posso explicar ferramentas, comandos e o fluxo do guia.';
    }
    if (/permiss/.test(n)) {
      var p = todasPermissoes();
      if (!p.length) return 'Não encontrei permissões declaradas nos artefatos. Abra o manifesto decodificado em “Ver manifesto” e confirme.';
      var perigosas = p.filter(function (x) {
        return /(CAMERA|RECORD_AUDIO|LOCATION|SMS|CONTACTS|PHONE|CALL_LOG|EXTERNAL_STORAGE|SYSTEM_ALERT_WINDOW)/.test(x);
      });
      return 'Encontrei ' + p.length + ' permissão(ões). Perigosas: ' + (perigosas.length ? perigosas.join(', ') : 'nenhuma evidente') +
        '.\n\nPermissão perigosa não é vulnerabilidade por si só: é uma pista. Verifique onde é usada no código e se o dado sai do aparelho.';
    }
    if (/url|endpoint|servidor|link/.test(n)) {
      var u = todasUrls();
      return u.length ? 'URLs encontradas (' + u.length + '):\n' + u.slice(0, 15).join('\n') +
        '\n\nConfira se são endpoints esperados. Nada aqui foi acessado — apenas lido do arquivo.' :
        'Não encontrei URLs nas strings lidas. Pode haver ofuscação ou construção dinâmica da string.';
    }
    if (/chave|secret|token|akia|aiza/.test(n)) {
      var ch = [];
      estado.arquivos.forEach(function (a) { ch = ch.concat((a.dados && a.dados.chaves) || []); });
      return ch.length ? 'Possíveis chaves detectadas: ' + ch.join(' | ') +
        '\n\nTrate como evidência sensível: não publique o valor em relatórios sem necessidade.' :
        'Não encontrei padrões de chave (AKIA, AIza, sk-) nas strings lidas.';
    }
    if (/hash|sha/.test(n)) {
      return estado.arquivos.map(function (a) {
        return a.nome + ': ' + ((a.dados && a.dados.hash) || 'hash não calculado para este tipo de arquivo');
      }).join('\n');
    }
    if (/nativ|\.so|ghidra|elf|binario/.test(n)) {
      var libs = [];
      estado.arquivos.forEach(function (a) { libs = libs.concat((a.dados && a.dados.libs) || []); });
      return libs.length ? 'Bibliotecas nativas: ' + libs.join(' | ') +
        '\n\nCada .so pode ser aberto no Ghidra (JDK 25 na versão atual). Aqui no navegador eu só listei os arquivos.' :
        'Nenhuma biblioteca nativa (.so) nos artefatos. Isso reduz a superfície de código sem verificação de tipo.';
    }
    if (/hook|frida|intercept/.test(n)) {
      var m = n.match(/([a-z_$][\w$]*)\s*\(/);
      return hookTexto(primeiraClasse(), m ? m[1] : 'onCreate');
    }
    if (/relatorio|documentar|markdown|evidencia|limite/.test(n)) return relatorioLocal();
    if (/rede|pcap|trafego|wireshark|dns/.test(n)) {
      var pcap = estado.arquivos.filter(function (a) { return a.tipo === 'pcap'; });
      return pcap.length ? pcap[0].resumo + '\n\nPara HTTPS, use proxy local com CA instalado no emulador; aqui o conteúdo TLS não é lido.' :
        'Carregue um .pcap clássico (não pcapng). O navegador lê conversas, DNS e HTTP sem enviar nada à rede.';
    }
    if (/manifest|componente|exportad/.test(n)) {
      var m = estado.arquivos.filter(function (a) { return a.dados && a.dados.manifesto; })[0];
      return m ? 'Manifesto decodificado no navegador. Componentes exportados: ' +
        ((m.dados.exportados || []).join(' | ') || 'nenhum explícito') + '\n\n' +
        m.dados.manifesto.split('\n').slice(0, 18).join('\n') :
        'Carregue um APK para eu decodificar o AndroidManifest.xml e listar permissões e componentes exportados.';
    }
    if (/opencode|terminal|cli/.test(n)) {
      return 'Use “Copiar prompt para OpenCode”: ele junta o contexto e o resumo dos artefatos num prompt pronto para colar no OpenCode no seu PC, onde há ferramentas de shell e arquivos. Aqui o agente só lê o que você carrega no navegador.';
    }
    if (/jadx|apktool|ghidra|frida|mobsf|ferramenta/.test(n)) {
      return 'Ferramentas principais: jadx (DEX → Java), apktool (manifesto/smali/recursos), Ghidra (nativo, exige JDK 25), adb (dispositivo), Frida (runtime), MobSF (scanner), tshark (rede). Veja a seção 1 para a lista completa por plataforma.';
    }
    if (/root|jailbreak|risco|seguro/.test(n)) {
      return 'Frida em processos de terceiros normalmente exige root/jailbreak. Sem isso, use Gadget reempacotado (modifica o APK) ou emulador descartável com root. Sempre tire snapshot “limpo” antes e restaure depois.';
    }
    if (/oi|ola|hey/.test(n)) return 'Oi! Carregue um APK, .pcap ou texto e pergunte sobre permissões, URLs, hooks, manifesto ou relatório.';
    return 'Posso respondê-lo sobre: permissões, URLs e chaves, hash, nativas/.so, manifesto, hooks Frida, captura de rede, relatório e ferramentas. Modo IA externa conecta um modelo OpenAI-compatible com ferramentas de leitura dos artefatos.';
  }

  /* ---------- chamada de IA externa com ferramentas ---------- */

  async function postChat(c, body) {
    var url = c.base.replace(/\/$/, '') + '/chat/completions';
    var resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + c.chave },
      body: JSON.stringify(body)
    });
    if (!resp.ok) throw new Error('HTTP ' + resp.status + ' — ' + (await resp.text()).slice(0, 300));
    return resp.json();
  }

  async function executarFerramenta(nome, args) {
    if (nome === 'obter_resumo') return { resumo: resumo() };
    if (nome === 'listar_arquivos') {
      return { arquivos: estado.arquivos.map(function (a) {
        return { nome: a.nome, tipo: a.tipo, tamanho: a.tamanho };
      }) };
    }
    if (nome === 'listar_permissoes') return { permissoes: todasPermissoes() };
    if (nome === 'buscar_texto') {
      var q = String(args.query || '').toLowerCase(), achados = [];
      estado.arquivos.forEach(function (a) {
        var fontes = (a.tipo === 'apk' || a.tipo === 'dex') ? a.bruto.strings : [a.bruto.texto || a.resumo];
        fontes.forEach(function (linha) {
          if (String(linha).toLowerCase().indexOf(q) >= 0 && achados.length < 25) {
            achados.push(a.nome + ': ' + String(linha).slice(0, 240));
          }
        });
      });
      return { query: q, total: achados.length, achados: achados };
    }
    if (nome === 'gerar_hook_frida') {
      return { script: hookTexto(args.classe || primeiraClasse(), args.metodo || 'onCreate') };
    }
    if (nome === 'salvar_markdown') {
      var nomeArq = String(args.titulo || 'relatorio-rea').replace(/[^A-Za-z0-9._-]/g, '_') + '.md';
      var blob = new Blob([String(args.conteudo || '')], { type: 'text/markdown' });
      var url = URL.createObjectURL(blob), a = document.createElement('a');
      a.href = url; a.download = nomeArq; document.body.appendChild(a); a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      return { salvo: nomeArq };
    }
    return { erro: 'Ferramenta desconhecida: ' + nome };
  }

  async function chamarIA(pergunta) {
    var c = carregarCfg();
    if (!c.chave) throw new Error('Cadastre sua chave em “Configurações da IA”. Ela fica só neste navegador e é enviada diretamente ao provedor escolhido.');
    var msgs = [{ role: 'system', content: SISTEMA }, {
      role: 'user', content: 'Artefatos carregados no navegador:\n' + resumo() + '\n\nPergunta atual: ' + pergunta
    }];
    estado.mensagens.slice(-8).forEach(function (h) {
      msgs.push({ role: h.role, content: h.texto });
    });
    var corpo = { model: c.modelo, messages: msgs, temperature: 0.2, tools: FERRAMENTAS_IA };
    var dados;
    try {
      dados = await postChat(c, corpo);
    } catch (e) {
      if (/tool|function/i.test(e.message)) {
        delete corpo.tools;
        dados = await postChat(c, corpo);
      } else throw e;
    }
    for (var rodada = 0; rodada < 5; rodada++) {
      var msg = dados.choices && dados.choices[0] && dados.choices[0].message;
      if (!msg) throw new Error('Resposta inesperada do provedor');
      if (msg.tool_calls && msg.tool_calls.length) {
        msgs.push(msg);
        for (var i = 0; i < msg.tool_calls.length; i++) {
          var tc = msg.tool_calls[i], args = {};
          try { args = JSON.parse(tc.function.arguments || '{}'); } catch (e) { args = {}; }
          var res;
          try { res = await executarFerramenta(tc.function.name, args); }
          catch (e) { res = { erro: e.message }; }
          logMsg('ferramenta', tc.function.name + ' → ' + JSON.stringify(res).slice(0, 400));
          msgs.push({ role: 'tool', tool_call_id: tc.id, content: JSON.stringify(res).slice(0, 20000) });
        }
        var prox = { model: c.modelo, messages: msgs, temperature: 0.2 };
        if (corpo.tools) prox.tools = FERRAMENTAS_IA;
        dados = await postChat(c, prox);
        continue;
      }
      return msg.content || '(sem resposta)';
    }
    return 'Atingi o limite de rodadas de ferramentas. Tente uma pergunta mais específica.';
  }

  /* ---------- interface ---------- */

  function html() {
    return '<h2>7 · Agente IA — engenharia reversa assistida</h2>' +
      '<p class="dica">Carregue um APK, DEX, .pcap, .xml, .smali ou .txt. O navegador extrai hash, manifesto, strings do DEX, bibliotecas nativas e conversas de rede — nada é enviado para servidor no modo local.</p>' +
      '<div class="agente-grid">' +
      '<div class="agente-col">' +
      '<h3>7.1 Artefatos</h3>' +
      '<label>Escolher arquivos<input id="entradaArquivos" type="file" multiple accept=".apk,.dex,.pcap,.cap,.txt,.xml,.smali,.json,.log,.md"></label>' +
      '<div id="zonaDrop" class="zona-drop">Ou arraste arquivos para cá</div>' +
      '<div id="listaArquivos" class="lista-arquivos"></div>' +
      '<h3>7.2 Modo</h3>' +
      '<label>Modo do agente<select id="modoAgente"><option value="local">Local — regras, sem internet</option><option value="ia">IA externa — chave própria + ferramentas</option></select></label>' +
      '<div id="cfgIA" class="cfg-ia" hidden>' +
      '<label>Base URL da API<input id="cfgBase" value="https://api.openai.com/v1"></label>' +
      '<label>Modelo<input id="cfgModelo" value="gpt-4o-mini"></label>' +
      '<label>Chave de API (só neste navegador)<input id="cfgChave" type="password" placeholder="sk-..."></label>' +
      '<p class="dica">Compatível com OpenAI. A chave fica no localStorage e vai direto ao provedor — não use chave corporativa em site público. Se o provedor bloquear ferramentas, o agente tenta sem elas.</p>' +
      '</div>' +
      '<h3>7.3 Resumo extraído</h3>' +
      '<pre id="resumoAgente">Nenhum artefato carregado.</pre>' +
      '</div>' +
      '<div class="agente-col">' +
      '<h3>7.4 Chat</h3>' +
      '<div id="chatAgente" class="chat-log"></div>' +
      '<div id="acoesAgente" class="acoes-rapidas">' +
      '<button type="button" data-pergunta="Resuma os artefatos com evidência, mapa, limites e desconhecidos">Analisar artefato</button>' +
      '<button type="button" data-pergunta="Quais permissões perigosas aparecem e por que se preocupar?">Permissões</button>' +
      '<button type="button" data-pergunta="Gere um hook Frida para um método interessante">Gerar hook</button>' +
      '<button type="button" data-pergunta="Monte um relatório markdown com o que foi encontrado">Documentar</button>' +
      '</div>' +
      '<label>Pergunta<textarea id="chatEntrada" rows="3" placeholder="Ex.: o que este APK faz com a câmera?"></textarea></label>' +
      '<div class="acoes"><button type="button" id="chatEnviar" class="primario">Enviar</button>' +
      '<button type="button" id="copiarOpenCode" class="secundario">Copiar prompt para OpenCode</button></div>' +
      '<p id="chatStatus" class="dica"></p>' +
      '</div></div>';
  }

  function logMsg(tipo, texto) {
    var log = el('chatAgente');
    if (!log) return;
    var d = document.createElement('div');
    d.className = 'msg ' + tipo;
    var rotulo = document.createElement('strong');
    rotulo.textContent = tipo === 'user' ? 'Você' : tipo === 'ferramenta' ? 'Ferramenta' : tipo === 'sistema' ? 'Sistema' : 'Agente';
    var corpo = document.createElement('div');
    corpo.innerHTML = md(texto);
    d.appendChild(rotulo); d.appendChild(corpo);
    log.appendChild(d);
    log.scrollTop = log.scrollHeight;
  }

  function setStatus(t) { var s = el('chatStatus'); if (s) s.textContent = t; }

  function atualizarArquivos() {
    var lista = el('listaArquivos'), res = el('resumoAgente');
    if (!lista || !res) return;
    lista.innerHTML = estado.arquivos.length
      ? estado.arquivos.map(function (a) {
          return '<div class="arquivo-item"><strong>' + esc(a.nome) + '</strong> — ' + esc(a.tipo) + ' · ' + fmt(a.tamanho) + '</div>';
        }).join('')
      : '<p class="dica">Nenhum arquivo carregado.</p>';
    res.textContent = resumo();
  }

  async function processarArquivo(nome, buf) {
    if (/\.apk$/i.test(nome)) return analisarApk(nome, buf);
    if (/\.dex$/i.test(nome)) return analisarDex(nome, buf);
    if (/\.(pcap|cap)$/i.test(nome)) return analisarPcap(nome, buf);
    return analisarTexto(nome, new TextDecoder('utf-8').decode(buf.slice(0, 2000000)));
  }

  async function carregarArquivos(files) {
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      try {
        var buf = await f.arrayBuffer();
        var art = await processarArquivo(f.name, buf);
        estado.arquivos.push(art);
        logMsg('sistema', 'Carregado: ' + f.name + ' (' + art.tipo + '). ' +
          'Pergunte sobre permissões, strings, hooks ou peça um relatório.');
      } catch (e) {
        logMsg('sistema', 'Falha ao ler ' + f.name + ': ' + e.message);
      }
    }
    atualizarArquivos();
  }

  async function enviar(texto) {
    if (estado.ocupado) return;
    var entrada = el('chatEntrada');
    var q = String(texto == null ? (entrada ? entrada.value : '') : texto).trim();
    if (!q) return;
    if (!el('autorizacao').checked) {
      setStatus('Marque a autorização no topo antes de usar o agente.');
      return;
    }
    if (entrada) entrada.value = '';
    logMsg('user', q);
    estado.mensagens.push({ role: 'user', texto: q });
    estado.ocupado = true;
    setStatus('Analisando…');
    try {
      var modo = el('modoAgente').value;
      var resposta = modo === 'ia' ? await chamarIA(q) : responderLocal(q);
      logMsg('agente', resposta);
      estado.mensagens.push({ role: 'assistant', texto: resposta });
      setStatus('');
    } catch (e) {
      logMsg('agente', 'Erro: ' + e.message);
      setStatus('');
    } finally {
      estado.ocupado = false;
    }
  }

  function copiarPrompt() {
    var texto = 'Você é um agente de engenharia reversa autorizada. Analise os artefatos abaixo ' +
      'e responda em português com evidência, mapa, limites e desconhecidos. ' +
      'Não ajude a burlar licenças, pagamentos, DRM nem a criar malware.\n\n' +
      resumo() + '\n\nTarefa: ';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(texto).then(function () {
        setStatus('Prompt copiado. Cole no OpenCode no seu PC.');
      });
    } else {
      var ta = document.createElement('textarea');
      ta.value = texto; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); document.body.removeChild(ta);
      setStatus('Prompt copiado. Cole no OpenCode no seu PC.');
    }
  }

  function montar() {
    var arquivosInput = el('entradaArquivos');
    if (!arquivosInput) return;
    var c = carregarCfg();
    el('cfgBase').value = c.base;
    el('cfgModelo').value = c.modelo;
    el('cfgChave').value = c.chave;
    el('modoAgente').addEventListener('change', function () {
      el('cfgIA').hidden = el('modoAgente').value !== 'ia';
    });
    ['cfgBase', 'cfgModelo', 'cfgChave'].forEach(function (id) {
      el(id).addEventListener('change', salvarCfg);
    });
    arquivosInput.addEventListener('change', function () { carregarArquivos(arquivosInput.files); });
    var zona = el('zonaDrop');
    zona.addEventListener('dragover', function (e) { e.preventDefault(); zona.classList.add('sobre'); });
    zona.addEventListener('dragleave', function () { zona.classList.remove('sobre'); });
    zona.addEventListener('drop', function (e) {
      e.preventDefault(); zona.classList.remove('sobre');
      carregarArquivos(e.dataTransfer.files);
    });
    el('chatEnviar').addEventListener('click', function () { enviar(); });
    var chatInput = el('chatEntrada');
    chatInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); enviar(); }
    });
    el('acoesAgente').addEventListener('click', function (e) {
      var b = e.target.closest('button[data-pergunta]');
      if (b) enviar(b.getAttribute('data-pergunta'));
    });
    el('copiarOpenCode').addEventListener('click', copiarPrompt);
    if (!estado.mensagens.length) {
      logMsg('agente', 'Agente pronto. Modo local funciona sem internet; modo IA usa sua chave e pode chamar ferramentas de leitura dos artefatos. Carregue um arquivo para começar.');
    }
    atualizarArquivos();
  }

  window.REA_AGENTE = {
    html: html, montar: montar, resumo: resumo, processar: processarArquivo
  };
})();
