# Instalação e restauração offline

Pesquisa em 07/12/2026. **Nenhuma ISO offline foi produzida.** A mídia fornecida pelo usuário continua intacta.

A Netgate documenta o Netgate Installer como método atual de instalação: a imagem não contém os pacotes do pfSense e busca os componentes pela Internet. Acrescentar o módulo ARTEX não fornece o sistema base, kernel, dependências e dados de instalação que faltam. [Netgate Installer](https://docs.netgate.com/pfsense/en/latest/install/netinstaller.html), [pré-requisitos](https://docs.netgate.com/pfsense/en/latest/install/install-pfsense.html).

## Caminho inicial: imagem restaurável do laboratório

A proposta é instalar uma vez a base oficial em ambiente de construção com saída controlada, verificar a edição/build e correções, incluir somente componentes já revisados e capturar o disco desligado. A imagem poderá então ser restaurada em outro disco virtual compatível e inicializada sem rede. Isso é restauração de uma instalação completa; não é uma ISO oficial nem um instalador universal. Migração para mini-PC exige ensaio específico de firmware, interfaces e armazenamento.

Uma cópia para recuperar o **mesmo firewall** pode preservar sua identidade, sob proteção de acesso. Um modelo para **novos firewalls** precisa de inicialização própria: novas credenciais administrativas, certificados e chaves de host, identidade do analisador e configuração de interfaces. Não publicar nem clonar segredos, licenças vinculadas ao dispositivo, leases, logs de clientes, IDs de coletores ou configurações de uma rede real. A sanitização e a criação de identidades ainda não foram implementadas.

`config.xml` sozinho não contém todos os binários instalados; a própria documentação alerta que pacotes precisam ser reinstalados em cenários de restauração. Uma mídia offline completa precisa preservar também os componentes necessários e suas dependências. [Backup de configuração](https://docs.netgate.com/pfsense/en/latest/backup/configuration.html).

## Segunda etapa: ISO completa própria

É tecnicamente plausível construir uma mídia contendo o sistema completo e um instalador local. O código público do pfSense inclui rotinas `create_distribution_tarball` e `create_iso_image`, que colocam um `base.txz` e um manifesto no diretório de instalação. Isso é evidência de um caminho de construção, **não comprova** que o snapshot examinado reproduza a versão mais recente ou que todas as fontes e repositórios necessários estejam disponíveis. [Fonte fixa examinada](https://github.com/pfsense/pfsense/blob/9363ac5b8651a1c7a333180425ce7719070f95f9/tools/builder_common.sh#L766).

Essa etapa precisa de builder FreeBSD separado, revisão das fontes e dependências da versão exata, mídia bootável BIOS/UEFI, manifesto com hashes e procedência, instalador local, teste do disco de destino e validação sem nenhuma interface conectada. A fabricação pode usar Internet; a **instalação final** deverá ser independente dela. Cache de pacotes isolado não prova que esse fluxo funciona. Não foi criado um builder nem executado código upstream nesta pesquisa.

O projeto não pressupõe que um artefato CE próprio seja idêntico ao binário oficial ou que uma instalação Plus possa ser transferida para outro dispositivo. A implementação deve manter os controles de elegibilidade e licenciamento pertinentes e identificar uma imagem personalizada como tal. O repositório público receberá código e receitas; mídias do sistema, imagens de VM e configurações privadas ficam fora do Git.

## Critérios para declarar pronto

- Registrar edição/build, kernel, pacotes, origem, hashes e correções aplicáveis; revisar avisos de segurança na data da fabricação.
- Ensaiar instalação ou restauração com NICs desconectadas, registrando cada etapa e ausência de dependência externa.
- Validar boot e recuperação em uma segunda VM nova, e depois no hardware alvo, usando disco de teste claramente identificado.
- Gerar identidades e credenciais por instalação; confirmar ausência de chaves de API e dados de clientes na mídia.
- Testar coleta, política local, TTL, reinício, reversão e funcionamento sem API. Inferência remota OpenAI continua dependendo de Internet; instalação offline não fornece um modelo local.

Os testes atuais de código e a compilação FreeBSD não satisfazem esses critérios. O estado permanece experimental, sem aprovação para produção.
