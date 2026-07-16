const db = require("./db");

db.query("SELECT NOW()", (err, result) => {

    if (err) {
        console.log(err);
    }
    else {
        console.log(result.rows);
    }

});