func (p *Parser) encryptParams(params map[string]string) (string, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	return p.encryptLureParams(b)
}

func (p *Parser) decryptParams(s string) (map[string]string, error) {
	b, err := p.decryptLureParams(s)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}
