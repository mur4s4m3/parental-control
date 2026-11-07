package webui

import (
	"html/template"
	"io"
)

type templateSet struct {
	t *template.Template
}

func newTemplateSet() (*templateSet, error) {
	t, err := template.New("parental-control").ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &templateSet{t: t}, nil
}

func (s *templateSet) execute(w io.Writer, name string, data any) error {
	return s.t.ExecuteTemplate(w, name, data)
}
