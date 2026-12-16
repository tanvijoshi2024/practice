import bcrypt
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr
import mysql.connector

app = FastAPI()


class UserLogin(BaseModel):
    email: EmailStr
    password: str


def database():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="sql@7314",
        database="register"
    )


def hash_password(password: bytes) -> bytes:
    return bcrypt.hashpw(password, b"$2b$12$......................")


@app.post("/register")
def register(data: UserLogin):
    connection = database()
    cursor = connection.cursor()
    password = data.password.encode("utf-8") #why is utf 8 used
    hashed = hash_password(password)

    query = """
    INSERT INTO register (email, password)
    VALUES (%s,%s)
    """
    values = (data.email, hashed.decode("utf-8"))
    cursor.execute(query, values)

    connection.commit()
    cursor.close()
    connection.close()

    return {
        "message": "registered successfully",
        "email": data.email
    }


@app.post("/login")
def student(data: UserLogin):
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="sql@7314",
        database="register"
    )
    cursor = connection.cursor(dictionary=True)
    query = """SELECT * FROM register
    WHERE email=%s 
    """

    cursor.execute(query, (data.email,))

    user = cursor.fetchone()

    cursor.close()
    connection.close()

    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    login_password = data.password.encode("utf-8")
    stored_hashed_password = user["password"].encode("utf-8")

    if bcrypt.checkpw(login_password, stored_hashed_password):
        return {"message": "Login successful", "email": data.email}
    else:
        raise HTTPException(status_code=401, detail="Invalid email or password")
