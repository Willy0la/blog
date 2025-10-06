import { configDotenv } from 'dotenv';
import express from 'express';
import Database from 'better-sqlite3'
import bcrypt from "bcrypt"
import jwt from 'jsonwebtoken'

configDotenv()
const db = new Database('ourApp.db')
db.pragma("journal_mode = WAL")
const app = express()

//database table
const createTables = db.transaction(()=>{
    db.prepare(`CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username STRING NOT NULL UNIQUE,
        password STRING NOT NULL)`).run()
})

createTables()

//
app.set("view engine", 'ejs' )
app.use(express.urlencoded({extended:false}))
app.use(express.static('public'))
app.use( function (req,res, next){
    res.locals.errors = []

    next()
})
app.get ('/', (req,res)=>{

    res.render('homepage')
} )

app.get('/login', (req,res)=>{
    res.render('login')
})
app.post('/register', (req,res)=>{
    const errors = []

    //validate data.type
    if(typeof req.body.username !== 'string' ) req.body.username = ''

    if(typeof req.body.password !== 'string' ) req.body.password = ''
    //take out space
    req.body.username = req.body.username.trim()
    if(!req.body.username) errors.push('You must provide  username')
    if(req.body.username&&req.body.username.length  <  3) errors.push("Username must have minimum of 3 characters")
    if(req.body.username&&!req.body.username.match(/^[A-Za-z0-9]+$/)) errors.push("Username must include this [A-Za-z0-9] character")

     if(!req.body.password) errors.push('You must provide  password')
    if(req.body.password&&req.body.password.length  < 11) errors.push("Password must be at least 12 character")
   


        if(errors.length){
            console.log(errors)
            return res.render("homepage", {errors})
        }

        const salt = bcrypt.genSaltSync( 12)
        req.body.password = bcrypt.hashSync(req.body.password, salt)

         const ourStatement =db.prepare("INSERT INTO users (username, password) VALUES(?, ?)")
        const result  = ourStatement.run(req.body.username, req.body.password)
        const lookupStatement = db.prepare("SELECT * FROM users WHERE ROWID = ?")
        const ourUser = lookupStatement.get(result.lastInsertRowid)
        const token = jwt.sign({exp:Math.floor(Date.now()/1000)+60*60*24, userId: ourUser.id}, process.env.JWTSECRET)

         res.cookie ("ourSimpleApp", token,{
            httpOnly:true,
            secure:true,
            sameSite:'strict',
            maxAge:1000 * 60 *60 *24
        })
   res.send("Thank you")
        //save new user into a database
        //prepare a sql statement for us

        //log the user give the user a cookie
       

      
})
app.listen(3000)