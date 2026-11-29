# My filters, edited with vim and uploaded with sieve-connect.
require ["fileinto", "variables", "envelope", "subaddress", "mailbox",
         "encoded-character", "relational", "comparator-i;ascii-numeric",
         "spamtest", "index", "date"];

/* Plus addressing: file into the folder named by the detail. */
if envelope :detail :matches "to" "*" {
    set :lower "folder" "${1}";
    if string :is "${folder}" "" { keep; stop; }
    fileinto :create "Plus/${folder}";
    stop;
}

if spamtest :value "ge" :comparator "i;ascii-numeric" "8" {
    fileinto "Junk";
    stop;
}

# Mailing lists by List-Id: "Name <id.example.org>".
if header :matches "list-id" "*<*>*" {
    set "list" "${2}";
    fileinto "Lists/${list}";
    stop;
}

if header :index 1 :contains "received" "${hex:62 79} mx.example.org" {
    keep;
}
