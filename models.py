from datetime import datetime
from flask_sqlalchemy import SQLAlchemy      #helps python to talk to database

db = SQLAlchemy()             #created the bridge between python and our sql database
#db is the database manager which can communicate with our database


class Star(db.Model):
    __tablename__ = "stars"

    id = db.Column(db.Integer, primary_key=True)    #creating a column named id for storing numbers and we are storing it uniquely

    text = db.Column(db.String(280), nullable=False)   #creating a column named text which will store string upto 280 characters and it cannot be empty

    tag = db.Column(db.String(50), default="win")    #creating a column named tag, and it will categorise the "wins" , and if we do not categorise, then by default the achievement will be termed as "win"

    brightness = db.Column(db.Integer, default=3)  #creating a column named brightness, this determines the brightness of each star(how much bright it is) in the range of 1 to 5, thats why we are storing in integer, and if we do not give the brightness level, then by default the program takes the brightness level to be 3

    date_added = db.Column(db.DateTime, default=datetime.utcnow)  #creating a column names date_added, this stores the actual date and time of our entry through the library imported in the beginning

    x = db.Column(db.Float, nullable=False)

    y = db.Column(db.Float, nullable=False)     #x and y are coordinates we are doing for placing the stars in the sky