# rustpost-rules v1 sha256=67b18b08f1e4f5cde2233e17405de3ff8ee34bcf83b98ad4b0965e5a3b306f4b
# {"rules":[{"id":"r00001","name":"Quote \" backslash \\ comment */ var ${x} – ñandú 日本 שלום مرحبا","enabled":true,"match":"all","conditions":[{"field":"subject","op":"contains","value":"say \"hi\" \\ ${name} */ * ?"},{"field":"from","op":"is","value":"josé@ejemplo.es"}],"exceptions":[],"actions":[{"type":"move","mailboxId":"M77","path":"Proyectos/\"Clientes\" \\ 2027"}],"stop":false}]}

require ["fileinto", "mailboxid"];

# Rule 1: Quote " backslash \ comment */ var ${x} – ñandú 日本 שלום مرحبا
if allof (header :contains "subject" "say \"hi\" \\ ${name} */ * ?", address :all :is "from" "josé@ejemplo.es") {
    fileinto :mailboxid "M77" "Proyectos/\"Clientes\" \\ 2027";
}
