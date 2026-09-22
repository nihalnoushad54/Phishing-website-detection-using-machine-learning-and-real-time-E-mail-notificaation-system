####How to run this file#####

Activate Virtual Environment

# 1. Navigate to the project directory
   cd Phishing-URL-Detection-master
 
# 2. Activate the virtual environment
   # On Windows:
   env\Scripts\activate
   # On Mac/Linux:
   source env/bin/activate

#  After Activating virtual Environment

#1. Move to file folder where the programs are saved
     cd Phishing-URL-Detection-master
#2.Installing Packages
	pip install -r requirements.txt


####Runing the program
python  app.py





##E-mail notification system 
DATASET = "phishing.csv"
MODEL_PATH = "pickle/model.pkl"

SENDER_EMAIL = "sample@gmail.com"
RECEIVER_EMAIL = "sample@gmail.com"

# Set this in Windows before running:
# set GMAIL_APP_PASSWORD=your_app_password
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD")

change the email sender and reciver
create Google App Password frst to Work SMTP
or else mail will will not sent 