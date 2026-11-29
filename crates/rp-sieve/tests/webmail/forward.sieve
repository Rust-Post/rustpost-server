# rustpost-rules v1 sha256=fbbdb9c9c0177bfa321ebcd5744667223755bd41f138952d83b93f6cf474b8f3
# {"rules":[{"id":"rc40d","name":"Forward copy","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"ana"}],"exceptions":[],"actions":[{"type":"forward","to":["ana@elsewhere.example","bo@elsewhere.example"],"keepCopy":true}],"stop":true},{"id":"rcfb1","name":"Forward only","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"carl"}],"exceptions":[],"actions":[{"type":"forward","to":["carl@elsewhere.example"],"keepCopy":false}],"stop":true}]}

require ["copy"];

# Rule 1: Forward copy
if address :all :contains "from" "ana" {
    redirect :copy "ana@elsewhere.example";
    redirect :copy "bo@elsewhere.example";
    stop;
}

# Rule 2: Forward only
if address :all :contains "from" "carl" {
    redirect "carl@elsewhere.example";
    stop;
}
