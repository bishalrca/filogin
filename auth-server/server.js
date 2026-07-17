require("dotenv").config();

const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const path = require("path");

const db = require("./db");

const app = express();


// Middleware
app.use(cors());
app.use(express.json());
app.use("/css", express.static(path.join(__dirname, "../css")));
app.use("/images", express.static(path.join(__dirname, "../images")));


// ============================
// Admin Authentication Middleware
// ============================

function adminAuth(req, res, next) {

    const token = req.headers.authorization?.split(" ")[1];


    if (!token) {
        return res.status(401).json({
            error: "No token provided"
        });
    }


    try {

        const decoded = jwt.verify(
            token,
            process.env.JWT_SECRET
        );


        if (decoded.role !== "admin") {
            return res.status(403).json({
                error: "Forbidden"
            });
        }


        next();


    } catch (err) {

        return res.status(401).json({
            error: "Invalid token"
        });

    }

}



// ============================
// Frontend Routes
// ============================

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "../index.html"));
});

app.get("/admin.html", (req, res) => {
    res.sendFile(path.join(__dirname, "../admin.html"));
});



// ============================
// Register User
// ============================

app.post("/register", async (req, res) => {

    const { email, password } = req.body;


    try {


        const hash = await bcrypt.hash(
            password,
            10
        );


        await db.query(
            `
            INSERT INTO users(email,password_hash)
            VALUES($1,$2)
            `,
            [
                email,
                hash
            ]
        );


        res.json({
            message: "User created"
        });



    } catch (err) {
        console.log(err);
        if (err.code === "23505") {
            return res.status(400).json({
                error: "Email already exists"
            });
        }
        res.status(500).json({
            error: "Database error: " + err.message
        });
    }

});



// ============================
// User Login
// ============================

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
            {
                id: user.id,
                role: "user"
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1h"
            }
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



// ============================
// Admin Login
// ============================

app.post("/admin-login", (req, res) => {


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



// ============================
// Secret Admin Data Route
// ============================

app.get(
    "/abintheghost",
    adminAuth,
    async (req, res) => {

        try {

            const result = await db.query(
                `
                SELECT
                    id,
                    email,
                    created_at
                FROM users
                ORDER BY created_at DESC
                `
            );

            res.json(result.rows);


        } catch (err) {

            console.log(err);

            res.status(500).json({
                error: "Database error"
            });

        }

    }
);



// ============================
// Start Server
// ============================


const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {

    console.log(
        `Server running on port ${PORT}`
    );

});