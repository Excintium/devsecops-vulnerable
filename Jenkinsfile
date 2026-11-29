pipeline {
    agent any

    options {
        disableConcurrentBuilds()
        timeout(time: 120, unit: 'MINUTES')
    }

    environment {
        IMAGE      = 'app-vulnerable'
        APP        = 'app-vulnerable'
        NETWORK    = 'devsecops'
        TARGET_URL = 'http://app-vulnerable:5000/hello?name=TEST'
    }

    stages {
        stage('Build') {
            steps {
                sh 'docker build -t $IMAGE .'
            }
        }

        stage('Test') {
            steps {
                sh 'docker run --rm $IMAGE python -B -m unittest -v test_app'
            }
        }

        stage('Analyze') {
            steps {
                script {
                    def scanner = tool 'SonarScanner'
                    withSonarQubeEnv('SonarQube') {
                        sh "${scanner}/bin/sonar-scanner -Dsonar.projectKey=devsecops-vulnerable -Dsonar.sources=app.py,Dockerfile -Dsonar.python.version=3.9"
                    }
                }
            }
        }

        // Deploy va antes de Security Test: ZAP necesita la app en ejecucion
        stage('Deploy') {
            steps {
                sh 'docker rm -f $APP || true'
                // Solo accesible desde este equipo y desde la red del laboratorio
                sh 'docker run -d --name $APP --network $NETWORK -p 127.0.0.1:5000:5000 $IMAGE'
                retry(5) {
                    sleep 3
                    sh '''docker exec $APP python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:5000/hello?name=TEST').read().decode())"'''
                }
            }
        }

        stage('Security Test') {
            steps {
                sh 'rm -rf reports && mkdir -p reports/dependency-check reports/zap'

                // 1) Analisis dinamico (DAST) con OWASP ZAP
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    sh '''
                        docker rm -f zap-scan || true
                        docker volume rm zap-wrk || true
                        docker run --rm --user root -v zap-wrk:/zap/wrk zaproxy/zap-stable chmod 777 /zap/wrk
                    '''
                    script {
                        // -I: las alertas no detienen el script; se revisan en el reporte
                        def codigo = sh(returnStatus: true, script: 'docker run --name zap-scan --network $NETWORK -v zap-wrk:/zap/wrk zaproxy/zap-stable zap-full-scan.py -t "$TARGET_URL" -r zap-report.html -m 1 -T 15 -I')
                        sh 'docker cp zap-scan:/zap/wrk/zap-report.html reports/zap/'
                        if (codigo != 0) {
                            error("ZAP termino con codigo ${codigo}")
                        }
                    }
                }

                // 2) Dependencias con OWASP Dependency-Check (sin clave NVD: la primera vez es lenta)
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    dependencyCheck odcInstallation: 'DP-Check',
                        additionalArguments: '--scan requirements.txt --enableExperimental --nvdDatafeed https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{0}.json.gz --format HTML --format XML --out reports/dependency-check --data /var/jenkins_home/dependency-check-data'
                    dependencyCheckPublisher pattern: 'reports/dependency-check/dependency-check-report.xml'
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**/*.html, reports/**/*.xml', allowEmptyArchive: true
            sh 'docker rm -f zap-scan || true'
        }
    }
}
