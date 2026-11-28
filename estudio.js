(function () {
  'use strict';

  var PADRAO = {
    titulo: 'APK IA ❤',
    subtitulo: 'Editado no site • engenharia reversa local',
    botao: '♡ 0 corações',
    corTitulo: '#FF8AA5',
    corSubtitulo: '#FF5C7A',
    corFundo: '#1A1218',
    corBotao: '#341A24'
  };
  var CAMPOS = ['titulo', 'subtitulo', 'botao', 'corTitulo', 'corSubtitulo', 'corFundo', 'corBotao'];
  var ROTULOS = {
    titulo: 'Título', subtitulo: 'Subtítulo', botao: 'Texto do coração',
    corTitulo: 'Cor do título', corSubtitulo: 'Cor do coração',
    corFundo: 'Cor do fundo', corBotao: 'Cor do botão'
  };
  var CURTIDAS = 0;

  function el(id) { return document.getElementById(id); }

  function html() {
    var campos = CAMPOS.map(function (chave) {
      var tipo = chave.indexOf('cor') === 0 ? 'color' : 'text';
      return '<label>' + ROTULOS[chave] + '<input id="est_' + chave + '" type="' + tipo +
        '" value="' + PADRAO[chave] + '" maxlength="60"></label>';
    }).join('');

    return '<h2>8 · Estúdio de interface — copiar e editar o APK</h2>' +
      '<p class="dica">Teste com uma <strong>cópia do APK IA</strong> (código próprio, pacote <code>com.buddyapps.apkaicoracao</code>). ' +
      'Edite os campos, veja a prévia e toque em <strong>Aplicar no app</strong>: o site abre o app instalado com a nova interface. ' +
      'O APK não é recompilado nem reassinado no navegador — a edição chega por um link direto.</p>' +
      '<div class="estudio-grid">' +
      '<div class="estudio-col">' +
      '<h3>8.1 Copiar o app base</h3>' +
      '<p class="dica">Baixe o APK assinado, abra o arquivo e toque em Instalar. O Android pode pedir confirmação. ' +
      'Depois use os campos abaixo para mudar a interface sem reinstalar.</p>' +
      '<div class="acoes"><a class="primario botao-link" href="apk-base.apk" download="APK-IA-coracao.apk">Baixar APK base</a></div>' +
      '<h3>8.2 Editar interface</h3>' + campos +
      '<div class="acoes">' +
      '<button type="button" id="estAplicar" class="primario">Aplicar no app</button>' +
      '<button type="button" id="estCopiar" class="secundario">Copiar link</button>' +
      '<button type="button" id="estResetar" class="secundario">Restaurar</button>' +
      '</div>' +
      '<p id="estStatus" class="dica"></p>' +
      '<pre id="estLink"></pre>' +
      '</div>' +
      '<div class="estudio-col">' +
      '<h3>8.3 Prévia ao vivo</h3>' +
      '<div id="estPreview" class="est-preview">' +
      '<div id="prevTitulo" class="prev-titulo"></div>' +
      '<div id="prevSub" class="prev-sub"></div>' +
      '<button type="button" id="prevBotao" class="prev-botao"></button>' +
      '<div class="prev-lista">APK do arquivo · Chat IA · Captura .pcap · Guia Linux<br>• apps instalados aparecem aqui</div>' +
      '</div>' +
      '<p class="dica">Na prévia, o coração também é clicável. No app, ele conta os toques.</p>' +
      '</div></div>';
  }

  function valores() {
    var v = {};
    CAMPOS.forEach(function (chave) {
      var campo = el('est_' + chave);
      v[chave] = campo ? campo.value : PADRAO[chave];
    });
    return v;
  }

  function link() {
    var v = valores();
    return 'apkia://estudio?' + CAMPOS.map(function (chave) {
      return encodeURIComponent(chave) + '=' + encodeURIComponent(v[chave]);
    }).join('&');
  }

  function status(texto) { var s = el('estStatus'); if (s) s.textContent = texto || ''; }

  function pintar() {
    var v = valores();
    var prev = el('estPreview'), tit = el('prevTitulo'), sub = el('prevSub'), bot = el('prevBotao');
    if (!prev || !tit || !sub || !bot) return;
    prev.style.background = v.corFundo;
    tit.style.color = v.corTitulo;
    tit.textContent = v.titulo;
    sub.style.color = v.corSubtitulo;
    sub.textContent = v.subtitulo;
    bot.style.color = v.corSubtitulo;
    bot.style.background = v.corBotao;
    bot.textContent = v.botao;
    var saida = el('estLink');
    if (saida) saida.textContent = link();
  }

  function montar() {
    if (!el('estAplicar')) return;
    CURTIDAS = 0;
    CAMPOS.forEach(function (chave) {
      el('est_' + chave).addEventListener('input', pintar);
    });
    el('prevBotao').addEventListener('click', function () {
      CURTIDAS++;
      el('prevBotao').textContent = '❤ ' + CURTIDAS + (CURTIDAS === 1 ? ' coração' : ' corações');
    });
    el('estAplicar').addEventListener('click', function () {
      if (!/^#[0-9a-f]{6}$/i.test(valores().corFundo)) {
        status('Cor do fundo inválida.');
        return;
      }
      status('Abrindo o app com a nova interface…');
      window.location.href = link();
    });
    el('estCopiar').addEventListener('click', function () {
      var texto = link();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(texto).then(function () { status('Link copiado.'); });
      } else {
        var ta = document.createElement('textarea');
        ta.value = texto; document.body.appendChild(ta); ta.select();
        document.execCommand('copy'); document.body.removeChild(ta);
        status('Link copiado.');
      }
    });
    el('estResetar').addEventListener('click', function () {
      CAMPOS.forEach(function (chave) { el('est_' + chave).value = PADRAO[chave]; });
      CURTIDAS = 0;
      pintar();
      status('Valores restaurados.');
    });
    pintar();
  }

  window.REA_ESTUDIO = { html: html, montar: montar };
})();
