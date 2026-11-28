(function () {
  'use strict';

  var FERRAMENTAS = {
    android: [
      ['jadx', 'Decompila classes.dex em Java legível. É a principal ferramenta para ler a lógica do app.'],
      ['apktool', 'Decodifica AndroidManifest.xml, recursos e smali; permite remontar o APK.'],
      ['Ghidra', 'Desmonta/decompila código nativo (lib/*.so). Na versão atual exige JDK 25 64-bit.'],
      ['adb', 'Conecta ao emulador/dispositivo: instalar, abrir, tirar logs e consultar propriedades.'],
      ['Frida + frida-tools', 'Instrumentação em tempo real: intercepta métodos e observa dados sem alterar o código.'],
      ['MobSF', 'Relatório automático de segurança (estático e dinâmico), normalmente via Docker.'],
      ['tshark / Wireshark', 'Captura e lê tráfego de rede (HTTP, TLS, DNS).'],
      ['objection', 'Auxilia em testes dinâmicos com Frida (runtime mobile security).']
    ],
    ios: [
      ['class-dump', 'Gera headers a partir do binário Objective-C; mostra classes, métodos e propriedades.'],
      ['Ghidra / Hopper', 'Desmontam e decompilam o binário e bibliotecas nativas do app.'],
      ['Frida + objection', 'Instrumentação em tempo real e manipulação de runtime; normalmente exige jailbreak.'],
      ['otool / nm', 'Inspecionam símbolos, dependências e estrutura do Mach-O.'],
      ['MobSF', 'Scanner automático com suporte a apps iOS (estático e dinâmico).'],
      ['tshark / Wireshark', 'Captura e leitura de tráfego de rede.']
    ],
    windows: [
      ['Ghidra', 'Desmonta e decompila executáveis e bibliotecas (PE). Gratuito e multiplataforma.'],
      ['x64dbg', 'Debugger user-mode para Windows; útil para observar chamadas e memória em execução.'],
      ['PE Explorer / Dependencies', 'Lêem importações, exportações e dependências do executável.'],
      ['Wireshark', 'Captura e interpreta tráfego de rede.'],
      ['Process Monitor', 'Observa acesso a arquivos, registro e processos em tempo real.']
    ],
    linux: [
      ['Ghidra', 'Desmonta e decompila ELF executáveis e bibliotecas compartilhadas.'],
      ['GDB', 'Debugger padrão; permite breakpoint, inspeção de registradores e memória.'],
      ['radare2 / rizin', 'Desmontagem e análise binária por linha de comando.'],
      ['readelf / nm / objdump', 'Lêem seções, símbolos e desmontagem de ELF.'],
      ['strace / ltrace', 'Mostram chamadas de sistema e chamadas de biblioteca em execução.'],
      ['Wireshark / tshark', 'Captura e leitura de tráfego de rede.']
    ]
  };

  var NOMES_PLATAFORMA = {
    android: 'Android', ios: 'iOS', windows: 'Windows', linux: 'Linux'
  };
  var NOMES_SISTEMA = {
    linux: 'Linux (Ubuntu/Debian)', windows: 'Windows', macos: 'macOS'
  };

  function estado() {
    return {
      app: document.getElementById('appNome').value.trim() || 'app',
      pkg: document.getElementById('appPkg').value.trim(),
      plataforma: document.getElementById('plataforma').value,
      sistema: document.getElementById('sistema').value,
      objetivo: document.getElementById('objetivo').value,
      nivel: document.getElementById('nivel').value
    };
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }

  function bloco(comandos) {
    return '<div class="bloco"><button class="copiar" type="button">Copiar</button><pre><code>' +
      esc(comandos.trim()) + '</code></pre></div>';
  }

  function secaoFerramentas(c) {
    var linhas = FERRAMENTAS[c.plataforma].map(function (f) {
      return '<tr><td><code>' + esc(f[0]) + '</code></td><td>' + esc(f[1]) + '</td></tr>';
    }).join('');
    return '<h2>1 · Ferramentas para ' + esc(NOMES_PLATAFORMA[c.plataforma]) + '</h2>' +
      '<p class="dica">Escolha pelos objetivos: estática para entender a estrutura, dinâmica para ver o que acontece em execução, rede para observar comunicações.</p>' +
      '<table><thead><tr><th>Ferramenta</th><th>Para que serve</th></tr></thead><tbody>' + linhas + '</tbody></table>' +
      '<p class="risco">Aviso: instrumentação em processos de terceiros em Android/iOS normalmente exige root/jailbreak. Nunca rode malware ou binários suspeitos fora de uma VM descartável.</p>';
  }

  function comandosInstalacao(c) {
    if (c.sistema === 'linux') {
      return '# Base (Ubuntu/Debian)\n' +
        'sudo apt update\n' +
        'sudo apt install -y git wget unzip python3-pip android-tools-adb docker.io tshark\n' +
        'sudo usermod -aG docker $USER   # faça logout/login depois\n\n' +
        '# JDK 25 (exigência do Ghidra atual)\n' +
        "wget -O /tmp/jdk25.tar.gz 'https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse'\n" +
        'sudo mkdir -p /opt/jdk25\n' +
        'sudo tar xzf /tmp/jdk25.tar.gz -C /opt/jdk25 --strip-components=1\n' +
        "echo 'export JAVA_HOME=/opt/jdk25' >> ~/.bashrc\n" +
        "echo 'export PATH=$JAVA_HOME/bin:$PATH' >> ~/.bashrc\n" +
        'source ~/.bashrc\n' +
        'java -version\n\n' +
        '# jadx\n' +
        'mkdir -p ~/tools\n' +
        'wget -O /tmp/jadx.zip https://github.com/skylot/jadx/releases/latest/download/jadx.zip\n' +
        'unzip -q /tmp/jadx.zip -d ~/tools/jadx\n' +
        "echo 'export PATH=$PATH:$HOME/tools/jadx/bin' >> ~/.bashrc\n\n" +
        '# apktool\n' +
        'wget -O ~/tools/apktool https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool\n' +
        'wget -O ~/tools/apktool.jar https://github.com/iBotPeaches/Apktool/releases/latest/download/apktool.jar\n' +
        'chmod +x ~/tools/apktool\n' +
        'sudo mv ~/tools/apktool ~/tools/apktool.jar /usr/local/bin/\n\n' +
        '# Frida e MobSF\n' +
        'python3 -m pip install --user frida-tools objection\n' +
        'docker pull opensecurity/mobile-security-framework-mobsf:latest\n' +
        'docker run -d --name mobsf -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest\n\n' +
        '# Ghidra: baixe o zip de https://github.com/NationalSecurityAgency/ghidra/releases\n' +
        '# (Assets: ghidra_<versao>_PUBLIC_<data>.zip), extraia e rode:\n' +
        'unzip -q ~/Downloads/ghidra_*.zip -d ~/tools/\n' +
        '~/tools/ghidra_*/ghidraRun';
    }
    if (c.sistema === 'windows') {
      return '# PowerShell como Administrador\n' +
        'winget install --id EclipseAdoptium.Temurin.25.JDK\n' +
        'winget install --id Git.Git\n' +
        'winget install --id Python.Python.3.12\n' +
        'winget install --id WiresharkFoundation.Wireshark\n\n' +
        '# Baixe manualmente e adicione ao PATH:\n' +
        '# jadx: https://github.com/skylot/jadx/releases\n' +
        '# apktool + apktool.jar: https://ibotpeaches.github.io/Apktool/install/\n' +
        '# Ghidra: https://github.com/NationalSecurityAgency/ghidra/releases\n\n' +
        'pip install frida-tools objection\n\n' +
        '# MobSF (Docker Desktop instalado)\n' +
        'docker pull opensecurity/mobile-security-framework-mobsf:latest\n' +
        'docker run -d --name mobsf -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest\n\n' +
        'adb devices';
    }
    return '# macOS (Homebrew)\n' +
      'brew install git wget python adb libimobiledevice wireshark\n' +
      'brew install --cask temurin@25\n' +
      'brew install --cask ghidra\n\n' +
      '# jadx e apktool\n' +
      'brew install jadx apktool\n\n' +
      'python3 -m pip install --user frida-tools objection\n\n' +
      '# MobSF (Docker Desktop)\n' +
      'docker pull opensecurity/mobile-security-framework-mobsf:latest\n' +
      'docker run -d --name mobsf -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest\n\n' +
      'adb devices';
  }

  function secaoInstalacao(c) {
    var extra = c.plataforma === 'android'
      ? '<p>Abra <code>http://localhost:8000</code> para o MobSF. Credenciais padrão: <code>mobsf</code> / <code>mobsf</code> — troque depois.</p>'
      : '<p>Para iOS, a instalação de ferramentas de jailbreak fica fora deste guia; use um dispositivo de teste descartável.</p>';
    return '<h2>2 · Instalação e configuração — ' + esc(NOMES_SISTEMA[c.sistema]) + '</h2>' +
      '<p class="dica">Cada bloco explica o que instala. Execute no terminal do seu sistema, uma etapa por vez.</p>' +
      '<h3>2.1 Dependências, JDK, decompiladores e scanner</h3>' +
      bloco(comandosInstalacao(c)) +
      '<h3>2.2 Conferência rápida</h3>' +
      bloco('java -version\njadx --version\napktool -version\nadb version\nfrida-ps --version\npython3 --version') +
      extra +
      '<p class="risco">Risco: o Ghidra executa análise de binários desconhecidos. Leia os Security Advisories oficiais antes de abrir arquivos não confiáveis.</p>';
  }

  function secaoAmbiente(c) {
    return '<h2>3 · Ambiente seguro e isolado</h2>' +
      '<p class="dica">Nunca use seu aparelho principal. Crie uma VM (VirtualBox/VMware) ou um emulador Android sem Google Play, com conta de teste e snapshot chamado <code>limpo</code>.</p>' +
      '<h3>3.1 Antes de qualquer teste</h3>' +
      '<ol>' +
      '<li>Crie a VM ou o emulador e instale o sistema.</li>' +
      '<li>Tire um snapshot <code>limpo</code> logo após a instalação.</li>' +
      '<li>Desative sincronização de contas reais e dados pessoais.</li>' +
      '<li>Restaure o snapshot ao final de cada rodada de testes.</li>' +
      '</ol>' +
      '<h3>3.2 Conferindo o dispositivo conectado</h3>' +
      bloco('adb start-server\nadb devices\nadb shell getprop ro.build.version.release\nadb shell getprop ro.product.model') +
      '<p class="risco">Root/jailbreak: Frida em processos de terceiros normalmente exige privilégios elevados. Sem root, use o Frida Gadget reempacotado (modifica o APK e pode ferir termos de uso) ou o modo dinâmico do MobSF. Prefira emulador descartável com root.</p>';
  }

  function secaoFluxo(c) {
    var alvo = c.pkg ? 'com.buddyapps.apkai' : 'app';
    var PACOTE = esc(c.pkg || 'com.exemplo.app');
    var estatica;
    if (c.plataforma === 'android') {
      estatica = 'mkdir -p rea && cd rea\n' +
        'cp ~/Downloads/' + esc(c.app.replace(/[^A-Za-z0-9._-]/g, '_')) + '.apk app.apk\n' +
        'sha256sum app.apk | tee hash.txt\n' +
        'apktool d app.apk -o app-decoded\n' +
        'jadx -d app-jadx app.apk\n' +
        "grep -R -n -E 'https?://|AKIA|AIza|password|secret' app-jadx | head -50\n" +
        "find app-decoded/lib -name '*.so' 2>/dev/null";
    } else if (c.plataforma === 'ios') {
      estatica = 'mkdir -p rea && cd rea\n' +
        'shasum -a 256 Payload.app > hash.txt\n' +
        'class-dump -H Payload.app -o headers\n' +
        'otool -L Payload.app | head -40\n' +
        'nm -gU Payload.app | head -50';
    } else if (c.plataforma === 'windows') {
      estatica = 'mkdir rea && cd rea\n' +
        'certutil -hashfile app.exe SHA256\n' +
        'Dependencies.exe app.exe\n' +
        'strings app.exe | findstr /i "http password secret"';
    } else {
      estatica = 'mkdir -p rea && cd rea\n' +
        'sha256sum app | tee hash.txt\n' +
        'readelf -h app\n' +
        'readelf -S app | head -40\n' +
        'nm -D app | head -50\n' +
        'objdump -d app | head -80\n' +
        'strings app | grep -Ei "http|password|secret" | head -30';
    }

    var dinamica;
    if (c.plataforma === 'android') {
      dinamica = 'adb install -r app.apk\n' +
        'adb shell am start -n ' + PACOTE + '/.MainActivity\n' +
        'frida-ps -U\n' +
        'frida -U -f ' + PACOTE + ' -l hook.js\n' +
        'adb logcat | grep -i ' + esc(c.app.toLowerCase().replace(/[^a-z0-9]/g, ''));
    } else if (c.plataforma === 'ios') {
      dinamica = 'frida-ps -U\nfrida -U -f ' + PACOTE + ' -l hook.js\nobjection -g ' + PACOTE + ' explore';
    } else if (c.plataforma === 'windows') {
      dinamica = 'x64dbg app.exe        # breakpoint, passo a passo, registradores\n' +
        'Procmon.exe           # arquivos, registro e processos';
    } else {
      dinamica = 'gdb ./app\n(gdb) break main\n(gdb) run\n' +
        'strace -f -o chamadas.txt ./app\n' +
        'ltrace -f ./app';
    }

    var hook = c.plataforma === 'android' || c.plataforma === 'ios'
      ? '<h4>Hook de exemplo (Frida, Android)</h4>' + bloco(
          'Java.perform(function () {\n' +
          '  var D = Java.use("' + PACOTE + '.DetailActivity");\n' +
          '  D.montarRelatorio.implementation = function () {\n' +
          '    console.log("[hook] montarRelatorio chamado");\n' +
          '    return this.montarRelatorio();\n' +
          '  };\n' +
          '});')
      : '';

    return '<h2>4 · Fluxo de análise</h2>' +
      '<div class="etapa"><h3>4.1 Estática — extrair, decompilar, ler estrutura</h3>' +
      '<p>Não execute o app. Extraia o pacote, gere o hash, decodifique o manifesto e leia as strings. A ordem recomendada é: permissões e componentes exportados → classes e lógica → strings suspeitas → bibliotecas nativas.</p>' +
      bloco(estatica) +
      '<p>Para cada biblioteca nativa encontrada, abra no Ghidra e use o Decompiler. Se não houver código nativo, o Ghidra não acrescenta nada nesta análise.</p></div>' +
      '<div class="etapa"><h3>4.2 Dinâmica — rodar e observar</h3>' +
      '<p>Instale no emulador descartável, anexe o debugger ou o Frida e observe chamadas, logs e arquivos criados.</p>' +
      bloco(dinamica) + hook +
      '<p class="risco">Risco: anexar a processos de terceiros exige root/jailbreak na maioria dos casos. Use apenas seu app ou ambiente autorizado.</p></div>' +
      '<div class="etapa"><h3>4.3 Rede — capturar e interpretar</h3>' +
      '<p>Capture o tráfego e filtre por HTTP/TLS/DNS. Para ver conteúdo HTTPS, configure um proxy local (Burp/ZAP) e instale o CA no emulador.</p>' +
      bloco("tshark -i any -f 'tcp port 80 or tcp port 443' -w captura.pcap\n" +
        '# Wireshark: filtro http || tls || dns\n' +
        '# Android: proxy do sistema (desfaz depois com :0)\n' +
        'adb shell settings put global http_proxy 127.0.0.1:8080\n' +
        'adb shell settings put global http_proxy :0') +
      '<p>Exemplo citado: ' + esc(c.app) + ' não faz chamadas de rede; a captura serve para confirmar isso. Para praticar interceptação, use um app de teste com HTTP.</p></div>';
  }

  function secaoInterpretar() {
    return '<h2>5 · Como ler os resultados e documentar</h2>' +
      '<p>Separe sempre quatro partes. Isso evita transformar uma pista em afirmação sem base.</p>' +
      '<ul>' +
      '<li><strong>Evidência:</strong> arquivo, linha, endereço, hash ou captura que sustenta o que você viu.</li>' +
      '<li><strong>Achado:</strong> o que é, impacto provável e severidade.</li>' +
      '<li><strong>Limites:</strong> o que o método não prova (ex.: código nativo não analisado).</li>' +
      '<li><strong>Desconhecidos:</strong> perguntas que ficaram sem resposta.</li>' +
      '</ul>' +
      '<p>Uma string <code>http://</code> não é vulnerabilidade por si só. Classifique como <em>confirmado</em>, <em>provável</em> ou <em>inconclusivo</em>.</p>' +
      '<h3>Modelo de relatório</h3>' +
      bloco('# Relatório — nome do app\n' +
        'Data:\n' +
        'Escopo: análise local autorizada\n' +
        'Hash SHA-256:\n\n' +
        '## Evidência\n' +
        '- Manifest: permissões e componentes exportados\n' +
        '- Decompilação: classes e métodos lidos\n' +
        '- Dinâmica: hooks e logs confirmados\n\n' +
        '## Achados\n' +
        '1. Título — severidade — impacto — evidência\n\n' +
        '## Limites\n' +
        '- Código nativo, servidor e runtime não cobertos\n\n' +
        '## Desconhecidos\n' +
        '- Tráfego real, finalidade de cada chamada') +
      '<p>O botão <strong>Baixar relatório .md</strong> gera esse modelo já preenchido com o contexto que você informou.</p>';
  }

  var CHECKS = [
    'Ferramentas da plataforma instaladas e funcionando',
    'JDK 25 instalado e Ghidra abre sem erro (quando aplicável)',
    'MobSF acessível em localhost:8000',
    'VM/emulador criado com snapshot limpo',
    'App copiado e hash SHA-256 anotado',
    'Manifesto/estrutura lido e strings varridas',
    'Hook dinâmico executou e registrou a chamada',
    'Captura de rede gerada e interpretada',
    'Relatório com evidência, limites e desconhecidos escrito'
  ];
  var CHAVE = 'rea-lab-checklist-v1';

  function lerChecks() {
    try {
      var v = JSON.parse(localStorage.getItem(CHAVE) || '[]');
      return Array.isArray(v) ? v : [];
    } catch (e) { return []; }
  }

  function secaoChecklist() {
    var marcad = lerChecks();
    var itens = CHECKS.map(function (t, i) {
      return '<label><input type="checkbox" data-i="' + i + '"' + (marcad[i] ? ' checked' : '') + '><span>' + esc(t) + '</span></label>';
    }).join('');
    return '<h2>6 · Checklist final</h2>' +
      '<p class="dica">Marque conforme confirma cada item. O progresso fica salvo neste navegador.</p>' +
      '<div class="checklist">' + itens + '</div>' +
      '<div class="barra"><div id="barraProgresso"></div></div>' +
      '<p class="progresso" id="txtProgresso"></p>';
  }

  var SECOES = {
    ferramentas: secaoFerramentas,
    instalacao: secaoInstalacao,
    ambiente: secaoAmbiente,
    fluxo: secaoFluxo,
    interpretar: secaoInterpretar,
    checklist: secaoChecklist,
    assistente: function (c) {
      return window.REA_AGENTE ? window.REA_AGENTE.html(c) : '<h2>7 · Agente IA</h2><p>Carregando…</p>';
    },
    estudio: function (c) {
      return window.REA_ESTUDIO ? window.REA_ESTUDIO.html(c) : '<h2>8 · Estúdio</h2><p>Carregando…</p>';
    },
    analisador: function (c) {
      return window.REA_ANALISADOR ? window.REA_ANALISADOR.html(c) : '<h2>9 · Analisador</h2><p>Carregando…</p>';
    }
  };

  var secaoAtual = 'ferramentas';

  function render() {
    var c = estado();
    document.getElementById('conteudo').innerHTML = SECOES[secaoAtual](c);
    document.querySelectorAll('#abas button').forEach(function (b) {
      b.classList.toggle('ativo', b.getAttribute('data-secao') === secaoAtual);
    });
    document.querySelectorAll('.copiar').forEach(function (b) {
      b.addEventListener('click', function () {
        var texto = b.parentElement.querySelector('code').textContent;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(texto).then(function () {
            b.textContent = 'Copiado';
            setTimeout(function () { b.textContent = 'Copiar'; }, 1400);
          });
        } else {
          var ta = document.createElement('textarea');
          ta.value = texto; document.body.appendChild(ta); ta.select();
          document.execCommand('copy'); document.body.removeChild(ta);
          b.textContent = 'Copiado';
          setTimeout(function () { b.textContent = 'Copiar'; }, 1400);
        }
      });
    });
    document.querySelectorAll('.checklist input').forEach(function (cb) {
      cb.addEventListener('change', function () {
        var v = lerChecks();
        v[Number(cb.getAttribute('data-i'))] = cb.checked;
        localStorage.setItem(CHAVE, JSON.stringify(v));
        atualizarProgresso();
      });
    });
    if (secaoAtual === 'checklist') atualizarProgresso();
    if (secaoAtual === 'assistente' && window.REA_AGENTE) window.REA_AGENTE.montar(c);
    if (secaoAtual === 'estudio' && window.REA_ESTUDIO) window.REA_ESTUDIO.montar(c);
    if (secaoAtual === 'analisador' && window.REA_ANALISADOR) window.REA_ANALISADOR.montar(c);
  }

  function atualizarProgresso() {
    var v = lerChecks();
    var n = CHECKS.filter(function (_, i) { return !!v[i]; }).length;
    var barra = document.getElementById('barraProgresso');
    var txt = document.getElementById('txtProgresso');
    if (!barra || !txt) return;
    barra.style.width = Math.round(n / CHECKS.length * 100) + '%';
    txt.textContent = n + ' de ' + CHECKS.length + ' itens confirmados';
  }

  function relatorio() {
    var c = estado();
    var linhas = [
      '# Relatório — ' + c.app,
      '',
      'Data: ' + new Date().toLocaleString('pt-BR'),
      'Plataforma: ' + NOMES_PLATAFORMA[c.plataforma],
      'Sistema do analista: ' + NOMES_SISTEMA[c.sistema],
      'Objetivo: ' + c.objetivo,
      'Nível: ' + c.nivel,
      'Pacote/identificador: ' + (c.pkg || '—'),
      'Escopo: análise local autorizada',
      '',
      '## Evidência',
      '- Hash SHA-256 do arquivo: (preencher)',
      '- Estrutura/permissões/componentes: (preencher)',
      '- Decompilação e strings: (preencher)',
      '- Hooks e captura de rede: (preencher)',
      '',
      '## Achados',
      '1. Título — severidade — impacto — evidência',
      '',
      '## Limites',
      '- Código nativo, servidor e runtime não cobertos',
      '',
      '## Desconhecidos',
      '- Tráfego real e finalidade de cada chamada',
      '',
      '## Checklist',
      ''
    ];
    var v = lerChecks();
    CHECKS.forEach(function (t, i) { linhas.push('- [' + (v[i] ? 'x' : ' ') + '] ' + t); });
    if (window.REA_AGENTE) {
      var artefatos = window.REA_AGENTE.resumo();
      if (artefatos.indexOf('Nenhum artefato') !== 0) {
        linhas.push('', '## Artefatos analisados no navegador', '', artefatos);
      }
    }
    return linhas.join('\n');
  }

  function baixar() {
    var blob = new Blob([relatorio()], {type: 'text/markdown;charset=utf-8'});
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'relatorio-rea-' + estado().app.replace(/[^A-Za-z0-9._-]/g, '_') + '.md';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  document.getElementById('formContexto').addEventListener('submit', function (e) {
    e.preventDefault();
    var ok = document.getElementById('autorizacao').checked;
    document.getElementById('erroAutorizacao').hidden = ok;
    if (!ok) return;
    render();
  });

  document.getElementById('abas').addEventListener('click', function (e) {
    var b = e.target.closest('button[data-secao]');
    if (!b) return;
    secaoAtual = b.getAttribute('data-secao');
    render();
  });

  document.getElementById('baixarRelatorio').addEventListener('click', function () {
    if (!document.getElementById('autorizacao').checked) {
      document.getElementById('erroAutorizacao').hidden = false;
      return;
    }
    baixar();
  });

  render();
})();
