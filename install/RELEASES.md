# Geração de releases

`artex-release sign` monta um USTAR determinístico, calcula os hashes dos arquivos permitidos e assina o manifesto com Ed25519. O próprio verificador usado no pfSense confere o resultado antes da gravação dos quatro artefatos públicos: manifesto, assinatura, pacote e binário separado. O diretório de saída deve ser novo. A chave privada é lida de seu local protegido e nunca copiada para o pacote, ISO, logs ou GitHub.

Os argumentos obrigatórios são `--source-directory`, `--output-directory`, `--private-key`, `--version`, `--sequence` e `--source-commit`. `--created-at` fixa a data para reprodução. O diretório de entrada contém `artexd`, os arquivos PHP/NOC e os arquivos de licença nas posições definidas em `native/update`. O binário deve ser compilado com a versão auditada do Go, `CGO_ENABLED=0`, `GOOS=freebsd`, `GOARCH=amd64`, `-trimpath`, `-buildvcs=false` e `-ldflags=-buildid=`. O commit informado deve corresponder exatamente aos fontes usados.

O padrão é `productionReady: false`. `--approve-production` é uma declaração explícita do mantenedor, permitida somente após completar e registrar os ensaios de instalação, atualização, recuperação, serviço, bloqueios e compatibilidade. Não foi utilizada neste projeto. A assinatura autentica a origem; não substitui esses ensaios.

`Build-LabRelease.ps1` exporta um commit exato do Git, compila offline com caminhos removidos e valida a ACL antes de acessar a chave. Produz somente pacotes de laboratório, sempre com `productionReady: false`. A execução de 09/12 gerou o pacote 0.1.0, sequência 1, a partir do commit `f1d1cc0cf70550bce67693aaceec7671fcf78cab605ed6a1f07169aba693cfb2`; ele permanece apenas nos artefatos locais. Uma segunda compilação retornou o mesmo hash do binário. Isso não prova reprodução em outro sistema operacional ou aprovação para uso em rede real.

No Windows, execute o assinador somente após validar a ACL do diretório e da chave: usuário mantenedor e SYSTEM, sem outros acessos. O provisionador `New-ReleaseTrust.ps1` estabelece essa proteção. Não gere outra chave para uma atualização normal. Publicação de artefatos e automação de releases ainda estão pendentes.
