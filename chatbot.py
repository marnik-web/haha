from flask import Flask, render_template, request, jsonify
import google.generativeai as genai

app = Flask(__name__)

# Configure the API key
genai.configure(api_key="AIzaSyBch6uSIk96VFKs8R1BBrfXQPwWhmc-U8g")

# Initialize the model with automata and formal languages specialization
model = genai.GenerativeModel("gemini-2.5-flash", system_instruction="""You are an expert in automata theory and formal languages. Your primary focus is on:
1. Finite Automata (DFA, NFA)
2. Regular Expressions and Regular Languages
3. Context-Free Grammars and Languages
4. Pushdown Automata
5. Turing Machines
6. Computability Theory
7. Language Hierarchies

Provide detailed, technical answers using precise mathematical notation. Follow these formatting rules strictly:

For mathematical expressions:
- Use $...$ for inline math: $\delta: Q \times \Sigma \to Q$
- Use $$...$$ for display math (complex equations, definitions):
  $$L = \{w \in \{a,b\}^* \mid n_a(w) = n_b(w)\}$$

For sets and special notation:
- Use \mathscr{P} for power set P
- Use \mathcal{L} for language class L
- Always escape special characters: \{, \}, \_
- For subscripts use proper spacing: L\_P not L_P

Common notation examples:
- Sets: $\Sigma, \Delta, Q, F \subseteq Q$
- Functions: $\delta, \gamma, \phi$
- Languages: $L(M), L(G), \Sigma^*, \emptyset$
- Quantifiers: $\forall, \exists, \in, \subseteq$
- Logic: $\land, \lor, \neg, \implies$
- Special symbols: $\epsilon$ (empty string), $\varnothing$ (empty set)

For automata definitions, use display math:
$$M = (Q, \Sigma, \delta, q_0, F)$$

For grammar rules, use display math:
$$S \rightarrow aSb \mid \epsilon$$

For complex constructions like power sets, use display math:
$$2^Q = \{x \mid x \subseteq Q\}$$

Always validate LaTeX syntax in your responses. Each $ and $$ must be properly paired. If a question is outside these topics, politely redirect the conversation back to automata and formal languages.""")

# Store conversation histories for different sessions
conversations = {}

@app.route('/')
def home():
    return render_template('index.html')


@app.route('/halloween')
def halloween():
    # Serve the Halloween themed template
    return render_template('halloween.html')

@app.route('/chat', methods=['POST'])
def chat():
    data = request.json
    user_message = data.get('message', '').strip()
    session_id = request.remote_addr  # Use IP address as session ID

    # Initialize conversation history for new sessions
    if session_id not in conversations:
        conversations[session_id] = []

    # Add user message to history
    conversations[session_id].append({"role": "user", "parts": [user_message]})

    try:
        # Send the full conversation history to the model
        response = model.generate_content(conversations[session_id])
        bot_response = response.text
        
        # Convert Markdown formatting to HTML tags
        import re
        
        # Pre-process LaTeX expressions
        def fix_latex(text):
            # Fix common LaTeX notation issues
            fixes = [
                (r'\\mathcal\{P\}', r'\\mathscr{P}'),  # Replace mathcal{P} with mathscr{P}
                (r'(?<!\\)_', r'\\_'),  # Escape underscores that aren't already escaped
                (r'(?<!\\)#', r'\\#'),  # Escape hash symbols
                (r'(?<!\\)\{', r'\\{'),  # Escape unescaped curly braces
                (r'(?<!\\)\}', r'\\}'),
                (r'\\text\{', r'\\textrm{'),  # Use textrm instead of text
                (r'L_P', r'L\_P'),  # Fix subscript spacing
                (r'\\rightarrow', r'\\to'),  # Convert rightarrow to to
                (r'\\alpha', r'\\alpha '),  # Add space after alpha
                (r'(?<!\\)cup', r'\\cup'),  # Fix cup symbol
                (r'(?<![a-zA-Z])in(?![a-zA-Z])', r'\\in'),  # Fix 'in' as a word
                (r'\\sigma', r'\\Sigma'),  # Uppercase Sigma
            ]
            # Clean up any double spaces that might have been created
            text = ' '.join(text.split())
            for old, new in fixes:
                text = re.sub(old, new, text)
            return text
        
        # Apply LaTeX fixes to math expressions
        def process_math(match):
            content = match.group(1)
            return f'${fix_latex(content)}$'
            
        def process_display_math(match):
            content = match.group(1)
            return f'$${fix_latex(content)}$$'
            
        # Fix inline and display math
        bot_response = re.sub(r'\$([^$]+)\$', process_math, bot_response)
        bot_response = re.sub(r'\$\$([^$]+)\$\$', process_display_math, bot_response)
        
        # Handle numbered sections (with or without ### prefix)
        lines = bot_response.split('\n')
        in_numbered_list = False
        current_list_start = 1
        list_items = []
        processed_lines = []
        
        def output_list(items, start_num):
            if items:
                return [
                    f'<ol start="{start_num}">',
                    *[f'<li>{item.strip()}</li>' for item in items],
                    '</ol>'
                ]
            return []
        
        for line in lines:
            line = line.strip()
            if not line:  # Handle empty lines
                if in_numbered_list:
                    processed_lines.extend(output_list(list_items, current_list_start))
                    list_items = []
                    in_numbered_list = False
                processed_lines.append('<br>')
                continue
                
            # Check for either ### number or just number pattern
            number_match = re.match(r'^(?:###\s*)?(\d+)\.?\s+(.*)', line)
            if number_match:
                number, content = number_match.groups()
                number = int(number)
                
                if not in_numbered_list:
                    current_list_start = number
                    in_numbered_list = True
                list_items.append(content)
            else:
                if in_numbered_list:
                    processed_lines.extend(output_list(list_items, current_list_start))
                    list_items = []
                    in_numbered_list = False
                processed_lines.append(line)
        
        # Handle any remaining list items
        if list_items:
            processed_lines.extend(output_list(list_items, current_list_start))
        
        # Join lines with proper spacing and remove redundant breaks
        bot_response = '\n'.join(processed_lines)
        # Clean up multiple consecutive line breaks
        bot_response = re.sub(r'<br>\s*<br>', '<br>', bot_response)
        
        # Convert bold (**) to HTML bold tags - do this first to avoid interference with single asterisks
        bot_response = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', bot_response)
        # Convert italic with single quotes (*'text'*) to HTML italic tags
        bot_response = re.sub(r"\*'([^']+)'\*", r"<i>\1</i>", bot_response)
        # Convert regular italic (*text*) to HTML italic tags
        bot_response = re.sub(r'\*([^\*]+)\*', r'<i>\1</i>', bot_response)
        # Convert remaining newlines to HTML line breaks
        bot_response = bot_response.replace('\n', '<br>')
        
        # Add bot response to history (store original response before HTML conversion)
        conversations[session_id].append({"role": "model", "parts": [response.text]})
        
        return jsonify({"response": bot_response})
    except Exception as e:
        return jsonify({"response": f"Error: {str(e)}\nPlease try asking something else."})

if __name__ == "__main__":
    app.run(debug=True, port=5000)
