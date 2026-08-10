# from fastapi import FastAPI
# from fastapi.middleware.cors import CORSMiddleware

# app = FastAPI()

# # Enable CORS
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=["*"],
#     allow_credentials=True,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )

# @app.get("/")
# def root():
#     return {"message": "FastAPI is running!", "status": "healthy"}

# @app.get("/hello")
# def hello():
#     return {"message": "Hello from FastAPI! Your request was successfully routed through the gateway.", "status": "success"}

# @app.get("/status")
# def status():
#     return {"service": "FastAPI Backend", "status": "operational"}

# if __name__ == "__main__":
#     import uvicorn
#     print("\n" + "="*50)
#     print("🚀 FASTAPI BACKEND RUNNING on http://localhost:8000")
#     print("="*50 + "\n")
#     uvicorn.run(app, host="127.0.0.1", port=8000)