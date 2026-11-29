# rustpost-rules v1 sha256=ee7eb2797fd4b18fb30229b67915f5c885de587eb4d9866a3a1d07c3ecfa1e60
# {"rules":[{"id":"racb6","name":"No date","enabled":true,"match":"all","conditions":[{"field":"header","name":"Date","op":"notExists"}],"exceptions":[],"actions":[{"type":"delete"}],"stop":true}]}

require ["fileinto", "special-use"];

# Rule 1: No date
if not exists "Date" {
    fileinto :specialuse "\\Trash" "Trash";
    stop;
}
