const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const db = require("./db");

const app = express();

app.use(cors());
app.use(express.static("public"));


// Register
app.post("/register", async (req, res) => {

    const { email, password } = req.body;

    try {

        const hash = await bcrypt.hash(password, 10);

        await db.query(
            "INSERT INTO users(email, password_hash) VALUES($1,$2)",
            [email, hash]
        );

        res.json({
            message: "User created"
        });

    } catch (err) {

        console.log(err);

        res.status(400).json({
            error: "Email already exists"
        });
    }

});


// Login
app.post("/login", async (req, res) => {

    const { email, password } = req.body;

    try {

        const result = await db.query(
            "SELECT * FROM users WHERE email=$1",
            [email]
        );


        if (result.rows.length === 0) {
            return res.status(401).json({
                error: "Invalid credentials"
            });
        }


        const user = result.rows[0];


        const match = await bcrypt.compare(
            password,
            user.password_hash
        );


        if (!match) {
            return res.status(401).json({
                error: "Invalid credentials"
            });
        }


        const token = jwt.sign(
            { id: user.id },
            "secret_key",
            { expiresIn: "1h" }
        );


        res.json({
            token
        });


    } catch (err) {

        console.log(err);

        res.status(500).json({
            error: "Server error"
        });
    }

});

app.post("/admin-login", async (req, res) => {

    const { email, password } = req.body;


    if (
        email === process.env.ADMIN_EMAIL &&
        password === process.env.ADMIN_PASSWORD
    ) {

        const token = jwt.sign(
            {
                role: "admin"
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1h"
            }
        );


        return res.json({
            token
        });

    }


    res.status(401).json({
        error: "Invalid admin credentials"
    });

});


app.listen(5000, () => {
    console.log("Server running on port 5000");
});