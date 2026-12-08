# Dados sensíveis em logs

O workflow central analisa código alterado em Java, Kotlin, JavaScript, TypeScript,
Python, C# e Go. O merge é bloqueado quando a análise detecta um novo log que
recebe credenciais como tokens, senhas, chaves ou códigos de autenticação. O
check também identifica objetos de autenticação passados inteiros e alguns usos
de corpos e cabeçalhos de requisição.

Use mensagens com status da operação, motivo genérico da falha e identificadores
de correlação. O check mostra o arquivo e a linha, sem publicar o trecho de código.
Comentários `nosemgrep` e arquivos de configuração dos repositórios analisados
não desativam a política.

A análise compara as ocorrências na base e no resultado do merge. Ocorrências já
presentes na base seguem para correção nos respectivos repositórios. O Semgrep
analisa padrões locais. Fluxos entre arquivos e wrappers de logging desconhecidos
podem exigir regras adicionais.

Com Git, Python e Docker disponíveis, execute o teste de regressão a partir da
raiz deste repositório.

```sh
python security/sensitive-logs/test_check.py
```
