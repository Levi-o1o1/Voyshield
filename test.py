from openai import OpenAI

client = OpenAI(
    base_url='https://api.tokenrouter.com/v1',
    api_key='sk-WcYeA3ZemcIivpwWMVi2U6uzSgBaOFZ8q7rING0oU6lPw3FL',
)

messages = [
    {"role": "system", "content": "You are an intelligent assistant, please reply concisely."},
    {"role": "user", "content": "Hello, what kind of model are you?"},
]

stream = client.chat.completions.create(
    model="deepseek/deepseek-v4.1-flash-1214-free",
    messages=messages,
    stream=True,
    stream_options={"include_usage": True},
    extra_body={}
)

content_parts = []
for chunk in stream:
    if chunk.choices:
        delta = chunk.choices[0].delta
        if delta and delta.content:
            content_parts.append(delta.content)
            print(delta.content)

full_content = "".join(content_parts)

print(full_content)
