# rustpost-rules v1 sha256=88ea21176caad54c48b726797d0ae2c5ad7c2daea8f9e06db6f42057a3ca2ed9
# {"rules":[{"id":"r00001","name":"Subject contains","enabled":true,"match":"all","conditions":[{"field":"subject","op":"contains","value":"[ext]"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Subject contains
if header :contains "subject" "[ext]" {
    addflag "\\Seen";
}
