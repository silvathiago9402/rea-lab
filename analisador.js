(function () {
  'use strict';

  var atual = null;

  function el(id) { return document.getElementById(id); }

  function html() {
    return '<h2>9 · Analisador de APK autorizado</h2>' +
      '<p class="dica">Analise um APK, DEX ou captura de rede que você possui ou tem autorização legítima para examinar. ' +
      'Tudo acontece no navegador: hash, manifesto, permissões, strings do DEX e conversas de rede. ' +
      '<strong>Esta ferramenta não altera, recompila nem reaplica APKs</strong> — ela só lê e gera um relatório.</p>' +
      '<label class="check"><input type="checkbox" id="anaAutorizacao"> ' +
      'Declaro que o arquivo é meu, tenho permissão por escrito ou é estudo/CTF/pesquisa legítima.</label>' +
      '<label>Arquivo (APK, DEX, .pcap, texto)<input id="anaArquivo" type="file" accept=".apk,.dex,.pcap,.cap,.txt,.xml,.smali,.json,.log,.md"></label>' +
      '<div class="acoes"><button type="button" id="anaExecutar" class="primario">Analisar</button>' +
      '<button type="button" id="anaBaixar" class="secundario" disabled>Baixar relatório .md</button></div>' +
      '<p id="anaStatus" class="dica"></p>' +
      '<pre id="anaResultado">Nenhuma análise feita.</pre>' +
      '<p class="dica">A declaração de autorização fica registrada no relatório. Se o arquivo não for seu, pare aqui.</p>';
  }

  function status(texto) { var s = el('anaStatus'); if (s) s.textContent = texto || ''; }

  function relatorio(art, autorizado) {
    var dados = art.dados || {};
    var linhas = [
      '# Análise autorizada de artefato',
      '',
      'Data: ' + new Date().toLocaleString('pt-BR'),
      'Arquivo: ' + art.nome + ' (' + art.tipo + ')',
      'Tamanho: ' + art.tamanho + ' bytes',
      'SHA-256: ' + (dados.hash || 'não calculado para este tipo'),
      '',
      '## Declaração',
      autorizado
        ? 'O analista declarou que possui o artefato, tem permissão por escrito ou o uso é estudo/CTF/pesquisa legítima.'
        : 'SEM DECLARAÇÃO DE AUTORIZAÇÃO — relatório inválido para uso formal.',
      '',
      '## Evidência',
      art.resumo,
      '',
      '## Limites',
      '- Leitura local no navegador: sem execução, sem depuração e sem código nativo descompilado.',
      '- Nenhuma modificação foi aplicada ao arquivo original.',
      '- Este relatório não autoriza, por si só, a distribuição ou o uso do artefato.'
    ];
    return linhas.join('\n');
  }

  async function executar() {
    var entrada = el('anaArquivo');
    if (!el('anaAutorizacao').checked) {
      status('Marque a autorização antes de analisar.');
      return;
    }
    if (!entrada.files || !entrada.files.length) {
      status('Escolha um arquivo.');
      return;
    }
    if (!window.REA_AGENTE || !window.REA_AGENTE.processar) {
      status('Agente não carregado. Recarregue a página.');
      return;
    }
    status('Lendo o arquivo…');
    var f = entrada.files[0];
    try {
      var buf = await f.arrayBuffer();
      var art = await window.REA_AGENTE.processar(f.name, buf);
      atual = { art: art, md: relatorio(art, true) };
      el('anaResultado').textContent = art.resumo;
      el('anaBaixar').disabled = false;
      status('Análise concluída. Nenhum arquivo foi enviado.');
    } catch (e) {
      atual = null;
      el('anaResultado').textContent = 'Falha: ' + e.message;
      el('anaBaixar').disabled = true;
      status('Não foi possível ler o arquivo.');
    }
  }

  function baixar() {
    if (!atual) return;
    var blob = new Blob([atual.md], { type: 'text/markdown' });
    var url = URL.createObjectURL(blob), a = document.createElement('a');
    a.href = url;
    a.download = 'analise-autorizada-' + atual.art.nome.replace(/[^A-Za-z0-9._-]/g, '_') + '.md';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    status('Relatório baixado.');
  }

  function montar() {
    if (!el('anaExecutar')) return;
    el('anaExecutar').addEventListener('click', executar);
    el('anaBaixar').addEventListener('click', baixar);
  }

  window.REA_ANALISADOR = { html: html, montar: montar };
})();
